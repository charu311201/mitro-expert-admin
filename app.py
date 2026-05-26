import os
import math
import hmac
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    abort,
    session,
    flash,
    jsonify,
)
from pymongo import MongoClient, DESCENDING
from pymongo.errors import PyMongoError
from bson import ObjectId
from bson.errors import InvalidId
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "mito-admin-secret")

MONGO_URL = os.getenv("MONGO_URL", "mongodb://localhost:27017/")
MONGO_DB = os.getenv("MONGO_DB", "frndzupdev")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin@123")

client = MongoClient(MONGO_URL, serverSelectionTimeoutMS=10000)
db = client[MONGO_DB]

# ── Onboarding stage labels (ExpertOnboardingStage) ────────────────────────
ONBOARD_STAGES = {
    100: "Verification",
    200: "Completed",
    300: "Rejected",
    400: "Banned",
}

CALL_STATUS = {
    100: "Initiated",
    200: "Ringing",
    300: "Connected",
    400: "Ended",
    500: "Failed",
    600: "Cancelled",
}

CALL_TYPE = {100: "Voice", 200: "Video"}

CALL_DIRECTION = {
    100: "User → Expert",
    200: "Expert → User",
    300: "User → User",
}

# WalletTransactionType
TXN_TYPE = {
    100: "Credit",
    200: "Debit",
}

# WalletTransactionSourceType
TXN_SOURCE_TYPE = {
    100: "Coin",
    200: "Amount",
}

# WalletTransactionReferenceType
TXN_REF_TYPE = {
    100: "Call",
    200: "Recharge",
    300: "Payout",
    400: "Order",
    500: "Earning",
    600: "Refund",
    700: "Charges",
    800: "Daily Reward",
    850: "Affiliate Commission",
    900: "Reversal",
}

# ── Jinja2 filters ───────────────────────────────────────────────────────────

_IST = timezone(timedelta(hours=5, minutes=30))


def _to_ist(value):
    """Convert a UTC datetime (naive or aware) to IST."""
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        # MongoDB returns naive UTC datetimes
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(_IST)


@app.template_filter("dt")
def fmt_dt(value):
    if not value:
        return "—"
    ist = _to_ist(value)
    if ist:
        return ist.strftime("%d %b %Y, %H:%M")
    return str(value)


@app.template_filter("date_only")
def fmt_date(value):
    if not value:
        return "—"
    ist = _to_ist(value)
    if ist:
        return ist.strftime("%d %b %Y")
    return str(value)


@app.template_filter("duration")
def fmt_duration(seconds):
    if not seconds:
        return "0s"
    seconds = int(seconds)
    m, s = divmod(seconds, 60)
    h, m = divmod(m, 60)
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


@app.template_filter("coins")
def fmt_coins(value):
    if value is None:
        return "0"
    return f"{int(value):,}"


@app.template_filter("onboard")
def fmt_onboard(stage_id):
    return ONBOARD_STAGES.get(stage_id, f"Stage {stage_id}" if stage_id else "—")


@app.template_filter("call_status")
def fmt_call_status(status_id):
    return CALL_STATUS.get(status_id, str(status_id) if status_id else "—")


@app.template_filter("call_type")
def fmt_call_type(type_id):
    return CALL_TYPE.get(type_id, str(type_id) if type_id else "—")


@app.template_filter("call_direction")
def fmt_call_direction(direction_id):
    return CALL_DIRECTION.get(direction_id, str(direction_id) if direction_id else "—")


@app.template_filter("txn_type")
def fmt_txn_type(type_id):
    return TXN_TYPE.get(type_id, str(type_id) if type_id else "—")


@app.template_filter("txn_source")
def fmt_txn_source(source_type_id):
    return TXN_SOURCE_TYPE.get(source_type_id, str(source_type_id) if source_type_id else "—")


@app.template_filter("txn_ref")
def fmt_txn_ref(ref_type_id):
    return TXN_REF_TYPE.get(ref_type_id, str(ref_type_id) if ref_type_id else "—")


@app.template_filter("paise")
def fmt_paise(value):
    """Convert paise to rupees and format with ₹ symbol."""
    if value is None:
        return "₹0.00"
    return f"₹{int(value) / 100:,.2f}"


# ── Auth ─────────────────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated


# ── Helpers ──────────────────────────────────────────────────────────────────

def _not_deleted():
    return {"Deleted": {"$ne": True}}


def _safe_oid(value):
    try:
        return ObjectId(value)
    except Exception:
        return None


# ── Section filter specs ─────────────────────────────────────────────────────
#
# The admin app is split into three lifecycle stages. Each stage maps to a
# MongoDB filter over the `experts` collection so the same listing pipeline
# can power all three sections.
#
#   1. APPLICATIONS – applicants currently being reviewed (Verification stage,
#      not yet verified) plus any whose previous application was rejected.
#   2. ONBOARDING   – approved (IsVerified=True) but still finishing setup
#      (OnboardingStageId still at 100, i.e. not yet Completed).
#   3. DIRECTORY    – fully onboarded experts (Completed = 200, plus Banned
#      = 400 which are former experts that still belong in the catalog).
# ----------------------------------------------------------------------------

SECTION_FILTERS = {
    "applications": {
        "$or": [
            {"OnboardingStageId": 100, "IsVerified": {"$ne": True}},
            {"OnboardingStageId": 300},
        ],
    },
    "onboarding": {
        "OnboardingStageId": 100,
        "IsVerified": True,
    },
    "directory": {
        "OnboardingStageId": {"$in": [200, 400]},
    },
}


_EXPERT_PROJECTION = {
    "_id": 1,
    "UserId": 1,
    "WalletId": 1,
    "OnboardingStageId": 1,
    "IsVerified": 1,
    "VerifiedAt": 1,
    "IsBlocked": 1,
    "IsActive": 1,
    "IsOnline": 1,
    "IsBusyOnCall": 1,
    "AverageRating": 1,
    "RatingCount": 1,
    "CallStats": 1,
    "SortingScore": 1,
    "Introduction": 1,
    "OnboardingRejectionCount": 1,
    "CreatedAt": 1,
    "LastSeenAt": 1,
    "user._id": 1,
    "user.FirstName": 1,
    "user.LastName": 1,
    "user.DisplayName": 1,
    "user.EmailId": 1,
    "user.PhoneNumber": 1,
    "user.Dialcode": 1,
    "user.Username": 1,
    "user.IsActive": 1,
    "user.CreatedAt": 1,
    "wallet._id": 1,
    "wallet.Balance": 1,
    "wallet.CoinBalance": 1,
    "wallet.TotalEarningAmount": 1,
    "wallet.TotalPayoutAmount": 1,
    "wallet.ThisMonthEarningAmount": 1,
    "wallet.IsPayoutEnabled": 1,
    "wallet.IsPayoutAccountLinked": 1,
}


def _expert_listing_pipeline(section_match, search, status_filter):
    """Build the shared aggregation pipeline that joins user + wallet onto
    each expert document. Returns a list of pipeline stages."""
    expert_match = {**_not_deleted(), **section_match}

    if status_filter == "blocked":
        expert_match["IsBlocked"] = True
    elif status_filter == "active":
        expert_match["IsBlocked"] = {"$ne": True}
        expert_match["IsActive"] = True
    elif status_filter == "verified":
        expert_match["IsVerified"] = True
    elif status_filter == "unverified":
        expert_match["IsVerified"] = {"$ne": True}
    elif status_filter == "online":
        expert_match["IsOnline"] = True
    elif status_filter == "rejected":
        expert_match["OnboardingStageId"] = 300
    elif status_filter == "banned":
        expert_match["OnboardingStageId"] = 400

    pipeline = [
        {"$match": expert_match},
        {
            "$lookup": {
                "from": "users",
                "localField": "UserId",
                "foreignField": "_id",
                "as": "user",
            }
        },
        {"$unwind": {"path": "$user", "preserveNullAndEmptyArrays": True}},
        {
            "$lookup": {
                "from": "wallets",
                "localField": "WalletId",
                "foreignField": "_id",
                "as": "wallet",
            }
        },
        {"$unwind": {"path": "$wallet", "preserveNullAndEmptyArrays": True}},
    ]

    if search:
        pipeline.append(
            {
                "$match": {
                    "$or": [
                        {"user.FirstName": {"$regex": search, "$options": "i"}},
                        {"user.LastName": {"$regex": search, "$options": "i"}},
                        {"user.DisplayName": {"$regex": search, "$options": "i"}},
                        {"user.EmailId": {"$regex": search, "$options": "i"}},
                        {"user.PhoneNumber": {"$regex": search, "$options": "i"}},
                        {"user.Username": {"$regex": search, "$options": "i"}},
                    ]
                }
            }
        )

    return pipeline


def _fetch_expert_list(section, page=1, per_page=25, search="", status_filter=""):
    """Fetch a paginated expert list for a given lifecycle section.

    Returns a dict with keys: experts, total, page, total_pages, per_page,
    error (None on success, string message on failure).
    """
    section_match = SECTION_FILTERS.get(section, {})
    page = max(1, page or 1)

    try:
        base_pipeline = _expert_listing_pipeline(
            section_match, search, status_filter
        )

        count_result = list(
            db.experts.aggregate(base_pipeline + [{"$count": "n"}])
        )
        total = count_result[0]["n"] if count_result else 0
        total_pages = max(1, math.ceil(total / per_page))
        page = min(page, total_pages)

        paged_pipeline = base_pipeline + [
            {"$sort": {"CreatedAt": DESCENDING}},
            {"$skip": (page - 1) * per_page},
            {"$limit": per_page},
            {"$project": _EXPERT_PROJECTION},
        ]
        experts = list(db.experts.aggregate(paged_pipeline))

        return {
            "experts": experts,
            "total": total,
            "page": page,
            "total_pages": total_pages,
            "per_page": per_page,
            "error": None,
        }
    except PyMongoError as exc:
        app.logger.warning("Mongo query failed for section=%s: %s", section, exc)
        return {
            "experts": [],
            "total": 0,
            "page": 1,
            "total_pages": 1,
            "per_page": per_page,
            "error": "Could not load data from the database. Please try again.",
        }


def _compute_nav_counts():
    """Return per-section sidebar counts. Falls back to None on Mongo errors
    so the nav still renders without numbers."""
    try:
        return {
            "applications": db.experts.count_documents(
                {**_not_deleted(), **SECTION_FILTERS["applications"]}
            ),
            "onboarding": db.experts.count_documents(
                {**_not_deleted(), **SECTION_FILTERS["onboarding"]}
            ),
            "directory": db.experts.count_documents(
                {**_not_deleted(), **SECTION_FILTERS["directory"]}
            ),
        }
    except PyMongoError as exc:
        app.logger.warning("Nav-count query failed: %s", exc)
        return {"applications": None, "onboarding": None, "directory": None}


@app.context_processor
def inject_nav_counts():
    """Expose sidebar badge counts to every authenticated template render."""
    if not session.get("admin_logged_in"):
        return {}
    return {"nav_counts": _compute_nav_counts()}


# ── Routes ───────────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin_logged_in"):
        return redirect(url_for("applications_list"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        # Use constant-time comparison to prevent timing attacks
        username_ok = hmac.compare_digest(username, ADMIN_USERNAME)
        password_ok = hmac.compare_digest(password, ADMIN_PASSWORD)
        if username_ok and password_ok:
            session["admin_logged_in"] = True
            session.permanent = False
            next_url = request.args.get("next") or url_for("applications_list")
            # Safety: only allow relative redirects
            if not next_url.startswith("/"):
                next_url = url_for("applications_list")
            return redirect(next_url)
        error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def index():
    return redirect(url_for("applications_list"))


# ── Section views ────────────────────────────────────────────────────────────

@app.route("/applications")
@login_required
def applications_list():
    """Application Review — applicants awaiting an admin decision."""
    page = request.args.get("page", 1, type=int)
    search = request.args.get("q", "").strip()
    status_filter = request.args.get("status", "")

    result = _fetch_expert_list(
        section="applications",
        page=page,
        per_page=25,
        search=search,
        status_filter=status_filter,
    )

    return render_template(
        "applications/list.html",
        section="applications",
        experts=result["experts"],
        page=result["page"],
        total_pages=result["total_pages"],
        total=result["total"],
        per_page=result["per_page"],
        search=search,
        status_filter=status_filter,
        load_error=result["error"],
    )


@app.route("/onboarding")
@login_required
def onboarding_list():
    """Onboarding — verified experts still completing setup."""
    page = request.args.get("page", 1, type=int)
    search = request.args.get("q", "").strip()
    status_filter = request.args.get("status", "")

    result = _fetch_expert_list(
        section="onboarding",
        page=page,
        per_page=25,
        search=search,
        status_filter=status_filter,
    )

    return render_template(
        "onboarding/list.html",
        section="onboarding",
        experts=result["experts"],
        page=result["page"],
        total_pages=result["total_pages"],
        total=result["total"],
        per_page=result["per_page"],
        search=search,
        status_filter=status_filter,
        load_error=result["error"],
    )


@app.route("/experts")
@login_required
def experts_list():
    """Expert Directory — fully onboarded experts (Completed + Banned)."""
    page = request.args.get("page", 1, type=int)
    search = request.args.get("q", "").strip()
    status_filter = request.args.get("status", "")

    result = _fetch_expert_list(
        section="directory",
        page=page,
        per_page=25,
        search=search,
        status_filter=status_filter,
    )

    # ── Directory-only stats (Completed + Banned) ────────────────────────────
    stats = {"total": 0, "verified": 0, "blocked": 0, "online": 0, "avg_rating": 0.0}
    if not result["error"]:
        try:
            dir_match = {**_not_deleted(), **SECTION_FILTERS["directory"]}
            stats["total"] = db.experts.count_documents(dir_match)
            stats["verified"] = db.experts.count_documents(
                {**dir_match, "IsVerified": True}
            )
            stats["blocked"] = db.experts.count_documents(
                {**dir_match, "IsBlocked": True}
            )
            stats["online"] = db.experts.count_documents(
                {**dir_match, "IsOnline": True}
            )
            avg_rating_agg = list(
                db.experts.aggregate(
                    [
                        {"$match": {**dir_match, "AverageRating": {"$gt": 0}}},
                        {"$group": {"_id": None, "avg": {"$avg": "$AverageRating"}}},
                    ]
                )
            )
            stats["avg_rating"] = (
                round(avg_rating_agg[0]["avg"], 1) if avg_rating_agg else 0.0
            )
        except PyMongoError as exc:
            app.logger.warning("Directory stats query failed: %s", exc)

    return render_template(
        "experts/list.html",
        section="directory",
        experts=result["experts"],
        page=result["page"],
        total_pages=result["total_pages"],
        total=result["total"],
        per_page=result["per_page"],
        search=search,
        status_filter=status_filter,
        stats=stats,
        load_error=result["error"],
    )


# ── JSON API ─────────────────────────────────────────────────────────────────
#
# Exposes the same data as the HTML views, but as JSON. Useful for refresh
# buttons or future SPA integrations. Returns a uniform envelope:
#   { data: [...], total, page, total_pages, per_page, error }
# ----------------------------------------------------------------------------

def _serialise_expert(doc):
    """Convert ObjectIds and datetimes in an expert doc to JSON-safe types."""
    def cast(value):
        if isinstance(value, ObjectId):
            return str(value)
        if isinstance(value, datetime):
            return value.isoformat()
        if isinstance(value, dict):
            return {k: cast(v) for k, v in value.items()}
        if isinstance(value, list):
            return [cast(v) for v in value]
        return value

    return {k: cast(v) for k, v in doc.items()}


@app.route("/api/<section>")
@login_required
def api_section(section):
    if section not in SECTION_FILTERS:
        return jsonify({"error": "Unknown section"}), 404

    page = request.args.get("page", 1, type=int)
    search = request.args.get("q", "").strip()
    status_filter = request.args.get("status", "")

    result = _fetch_expert_list(
        section=section,
        page=page,
        per_page=request.args.get("per_page", 25, type=int),
        search=search,
        status_filter=status_filter,
    )

    return jsonify(
        {
            "data": [_serialise_expert(e) for e in result["experts"]],
            "total": result["total"],
            "page": result["page"],
            "total_pages": result["total_pages"],
            "per_page": result["per_page"],
            "error": result["error"],
        }
    )


@app.route("/experts/<expert_id>")
@login_required
def expert_detail(expert_id):
    oid = _safe_oid(expert_id)
    if not oid:
        abort(404)

    # ── Load expert + user + wallet ──────────────────────────────────────────
    pipeline = [
        {"$match": {"_id": oid}},
        {
            "$lookup": {
                "from": "users",
                "localField": "UserId",
                "foreignField": "_id",
                "as": "user",
            }
        },
        {"$unwind": {"path": "$user", "preserveNullAndEmptyArrays": True}},
        {
            "$lookup": {
                "from": "wallets",
                "localField": "WalletId",
                "foreignField": "_id",
                "as": "wallet",
            }
        },
        {"$unwind": {"path": "$wallet", "preserveNullAndEmptyArrays": True}},
    ]

    result = list(db.experts.aggregate(pipeline))
    if not result:
        abort(404)

    expert = result[0]
    user_id = expert.get("UserId")
    wallet_id = expert.get("WalletId")
    expert_id_oid = expert["_id"]

    # ── Related data ─────────────────────────────────────────────────────────
    transactions = []
    if wallet_id:
        transactions = list(
            db.wallettransactions.find(
                {"WalletId": wallet_id, "Deleted": {"$ne": True}}
            )
            .sort("CreatedAt", DESCENDING)
            .limit(25)
        )

    calls = []
    if user_id:
        calls = list(
            db.calllogs.find(
                {
                    "$or": [{"CallerId": user_id}, {"RecipientId": user_id}],
                    "Deleted": {"$ne": True},
                }
            )
            .sort("CreatedAt", DESCENDING)
            .limit(25)
        )
        # Enrich calls: fetch the other party's user info
        enriched_calls = []
        for call in calls:
            is_incoming = call.get("RecipientId") == user_id
            other_id = (
                call.get("CallerId")
                if is_incoming
                else call.get("RecipientId")
            )
            other_user = None
            if other_id:
                other_user = db.users.find_one(
                    {"_id": other_id}, {"FirstName": 1, "LastName": 1, "DisplayName": 1, "PhoneNumber": 1}
                )
            call["_other_user"] = other_user
            call["_is_incoming"] = is_incoming
            enriched_calls.append(call)
        calls = enriched_calls

    ratings = []
    if expert_id_oid:
        ratings = list(
            db.ratings.find(
                {"TargetId": expert_id_oid, "Deleted": {"$ne": True}}
            )
            .sort("CreatedAt", DESCENDING)
            .limit(25)
        )
        # Enrich ratings: fetch rater info
        for rating in ratings:
            rater_id = rating.get("RatedById")
            if rater_id:
                rater = db.users.find_one(
                    {"_id": rater_id}, {"FirstName": 1, "LastName": 1, "DisplayName": 1}
                )
                rating["_rater"] = rater

    payout_accounts = list(
        db.payoutaccounts.find(
            {"UserId": user_id, "Deleted": {"$ne": True}}
        )
    ) if user_id else []

    # ── Wallet summary totals ────────────────────────────────────────────────
    wallet = expert.get("wallet") or {}
    wallet_summary = {
        # Amounts are in paise; template uses |paise filter to display as ₹
        "balance": wallet.get("Balance", 0),
        "hold_balance": wallet.get("HoldBalance", 0),
        "coin_balance": wallet.get("CoinBalance", 0),
        "hold_coin_balance": wallet.get("HoldCoinBalance", 0),
        "total_earned": wallet.get("TotalEarningAmount", 0),
        "total_payout": wallet.get("TotalPayoutAmount", 0),
        "this_month": wallet.get("ThisMonthEarningAmount", 0),
        "last_month": wallet.get("LastMonthEarningAmount", 0),
        "total_coin_purchase": wallet.get("TotalCoinPurchase", 0),
        "this_month_coin_purchase": wallet.get("ThisMonthCoinPurchase", 0),
        "last_month_coin_purchase": wallet.get("LastMonthCoinPurchase", 0),
        "is_payout_enabled": wallet.get("IsPayoutEnabled", False),
        "is_payout_account_linked": wallet.get("IsPayoutAccountLinked", False),
    }

    # ── Computed call stats (from calllogs, not stored CallStats field) ────────
    # Mirrors ProfileDashboardOverviewQueryHandler.__get_call_stats logic.
    call_stats = {
        "IncomingCount": 0,
        "OutgoingCount": 0,
        "MissedCount": 0,
        "TotalIncomingSeconds": 0,
        "TotalOutgoingSeconds": 0,
    }
    if user_id:
        # Ended incoming calls: user called expert (DirectionId=100), expert is recipient
        ended_in = list(db.calllogs.aggregate([
            {"$match": {
                "RecipientId": user_id,
                "DirectionId": 100,   # USER_TO_EXPERT
                "StatusId": 400,      # ENDED
                "Deleted": {"$ne": True},
            }},
            {"$group": {
                "_id": None,
                "count": {"$sum": 1},
                "duration": {"$sum": {"$ifNull": ["$DurationSeconds", 0]}},
            }},
        ]))
        if ended_in:
            call_stats["IncomingCount"] = ended_in[0].get("count", 0)
            call_stats["TotalIncomingSeconds"] = ended_in[0].get("duration", 0)

        # Missed calls: failed/cancelled + has a rejected/cancelled/timeout event
        missed = list(db.calllogs.aggregate([
            {"$match": {
                "RecipientId": user_id,
                "DirectionId": 100,                  # USER_TO_EXPERT
                "StatusId": {"$in": [500, 600]},     # FAILED or CANCELLED
                "Deleted": {"$ne": True},
            }},
            {"$lookup": {
                "from": "calllogevents",
                "localField": "_id",
                "foreignField": "CallLogId",
                "as": "_events",
            }},
            {"$match": {
                "_events": {
                    "$elemMatch": {
                        "TypeId": {"$in": [105, 106, 107]},  # REJECTED, CANCELLED, TIMEOUT
                    }
                }
            }},
            {"$count": "missed"},
        ]))
        if missed:
            call_stats["MissedCount"] = missed[0].get("missed", 0)

        # Ended outgoing calls: expert called user (DirectionId=200), expert is caller
        ended_out = list(db.calllogs.aggregate([
            {"$match": {
                "CallerId": user_id,
                "DirectionId": 200,   # EXPERT_TO_USER
                "StatusId": 400,      # ENDED
                "Deleted": {"$ne": True},
            }},
            {"$group": {
                "_id": None,
                "count": {"$sum": 1},
                "duration": {"$sum": {"$ifNull": ["$DurationSeconds", 0]}},
            }},
        ]))
        if ended_out:
            call_stats["OutgoingCount"] = ended_out[0].get("count", 0)
            call_stats["TotalOutgoingSeconds"] = ended_out[0].get("duration", 0)

    return render_template(
        "experts/detail.html",
        expert=expert,
        transactions=transactions,
        calls=calls,
        ratings=ratings,
        payout_accounts=payout_accounts,
        wallet_summary=wallet_summary,
        call_stats=call_stats,
    )


# ── Error handlers ───────────────────────────────────────────────────────────

@app.errorhandler(404)
def page_not_found(e):
    return render_template("404.html"), 404


@app.errorhandler(500)
def server_error(e):
    return render_template("500.html"), 500


if __name__ == "__main__":
    app.run(debug=True, port=5000, host="0.0.0.0")
