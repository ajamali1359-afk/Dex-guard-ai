import os
import logging
from datetime import datetime, timedelta, timezone

import httpx
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes

BOT_TOKEN = os.getenv("BOT_TOKEN")
ADMIN_ID = int(os.getenv("ADMIN_ID", "0"))
FREE_SCANS_PER_DAY = int(os.getenv("FREE_SCANS_PER_DAY", "3"))

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
log = logging.getLogger("dex-guard-ai")

# Starter version: usage counters and premium access are kept in memory.
# A production launch should move these records to a database.
usage = {}
premium_until = {}

CHAINS = {
    "ethereum": "1",
    "bsc": "56",
    "polygon": "137",
    "arbitrum": "42161",
    "base": "8453",
}

def is_premium(user_id: int) -> bool:
    until = premium_until.get(user_id)
    return bool(until and until > datetime.now(timezone.utc))

def can_scan(user_id: int) -> bool:
    if is_premium(user_id) or user_id == ADMIN_ID:
        return True
    today = datetime.now(timezone.utc).date().isoformat()
    key = (user_id, today)
    return usage.get(key, 0) < FREE_SCANS_PER_DAY

def record_scan(user_id: int) -> None:
    if is_premium(user_id) or user_id == ADMIN_ID:
        return
    today = datetime.now(timezone.utc).date().isoformat()
    key = (user_id, today)
    usage[key] = usage.get(key, 0) + 1

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    msg = (
        "🛡 به Dex Guard AI خوش آمدید.\n\n"
        "برای بررسی یک توکن:\n"
        "/scan ethereum 0xContractAddress\n\n"
        "شبکه‌های پشتیبانی‌شده در نسخه اولیه:\n"
        "ethereum, bsc, polygon, arbitrum, base\n\n"
        f"سهمیه رایگان: روزانه {FREE_SCANS_PER_DAY} بررسی.\n"
        "این ابزار کمک‌تحلیلی است و تضمین‌کننده امنیت یا سود نیست."
    )
    await update.message.reply_text(msg)

async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "دستورها:\n"
        "/scan <network> <contract_address>\n"
        "/plans - اطلاعات طرح‌ها\n"
        "/id - نمایش شناسه عددی تلگرام شما"
    )

async def user_id_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(f"شناسه کاربری شما: {update.effective_user.id}")

async def plans(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "طرح رایگان: روزانه ۳ بررسی و گزارش خلاصه.\n"
        "طرح حرفه‌ای: سهمیه بالاتر و گزارش تکمیلی (پس از فعال‌سازی پرداخت).\n\n"
        "پرداخت خودکار هنوز در این نسخه فعال نیست. برای عرضه عمومی باید "
        "درگاه پرداخت و ثبت اشتراک به‌صورت امن راه‌اندازی شود."
    )

async def fetch_json(client: httpx.AsyncClient, url: str, params=None):
    response = await client.get(url, params=params, timeout=20)
    response.raise_for_status()
    return response.json()

async def scan_token(network: str, address: str):
    chain_id = CHAINS[network]
    async with httpx.AsyncClient(
        headers={"User-Agent": "DexGuardAI/0.1"}
    ) as client:
        dex = await fetch_json(
            client,
            "https://api.dexscreener.com/latest/dex/tokens/" + address
        )
        pairs = dex.get("pairs") or []
        pairs = [p for p in pairs if str(p.get("chainId", "")).lower() == network]
        pairs.sort(
            key=lambda p: float((p.get("liquidity") or {}).get("usd") or 0),
            reverse=True
        )

        security = {}
        try:
            security_data = await fetch_json(
                client,
                f"https://api.gopluslabs.io/api/v1/token_security/{chain_id}",
                params={"contract_addresses": address}
            )
            security = security_data.get("result", {}).get(address.lower(), {}) or {}
        except Exception as exc:
            log.warning("GoPlus lookup unavailable: %s", exc)

    if not pairs:
        return (
            "نتیجه بررسی DexScreener:\n"
            "برای این آدرس در شبکه انتخاب‌شده جفت معاملاتی پیدا نشد.\n\n"
            "ممکن است آدرس اشتباه باشد یا هنوز بازار فعالی وجود نداشته باشد. "
            "این نتیجه به‌تنهایی اثبات کلاهبرداری نیست."
        )

    pair = pairs[0]
    base = pair.get("baseToken") or {}
    liquidity = (pair.get("liquidity") or {}).get("usd")
    volume = (pair.get("volume") or {}).get("h24")
    price = pair.get("priceUsd")
    url = pair.get("url", "")

    flags = []
    checks = [
        ("is_honeypot", "احتمال Honeypot"),
        ("cannot_sell_all", "محدودیت فروش"),
        ("is_mintable", "قابلیت ضرب توکن"),
        ("owner_change_balance", "امکان تغییر موجودی توسط مالک"),
        ("hidden_owner", "مالک مخفی"),
        ("selfdestruct", "قابلیت تخریب قرارداد"),
        ("is_blacklisted", "قابلیت بلک‌لیست"),
        ("is_whitelisted", "فهرست سفید محدودکننده"),
    ]
    for key, label in checks:
        if str(security.get(key, "0")) == "1":
            flags.append("⚠️ " + label)

    lines = [
        "🛡 گزارش اولیه Dex Guard AI",
        f"شبکه: {network}",
        f"توکن: {base.get('name', 'نامشخص')} ({base.get('symbol', 'نامشخص')})",
        f"آدرس: {address}",
        f"قیمت تقریبی: {price or 'نامشخص'} USD",
        f"نقدینگی جفت برتر: {liquidity if liquidity is not None else 'نامشخص'} USD",
        f"حجم ۲۴ ساعته: {volume if volume is not None else 'نامشخص'} USD",
    ]
    if flags:
        lines += ["", "موارد هشدار گزارش‌شده:"] + flags
    else:
        lines += [
            "",
            "در داده‌های دریافتی از GoPlus هشدارهای مشخص‌شده‌ای ثبت نشد "
            "یا داده امنیتی در دسترس نبود."
        ]
    if url:
        lines += ["", f"صفحه جفت معاملاتی: {url}"]
    lines += [
        "",
        "محدودیت مهم: این بررسی خودکار و مقدماتی است؛ "
        "ممکن است داده‌ها ناقص یا قدیمی باشند. نبود هشدار به معنی امن بودن قطعی نیست. "
        "پیش از هر معامله، قرارداد و نقدینگی را مستقل بررسی کنید."
    ]
    return "\n".join(lines)

async def scan(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = update.effective_user.id
    if len(context.args) != 2:
        await update.message.reply_text(
            "فرمت درست:\n/scan ethereum 0xContractAddress"
        )
        return

    network, address = context.args[0].lower(), context.args[1].strip()
    if network not in CHAINS:
        await update.message.reply_text(
            "شبکه پشتیبانی نمی‌شود. یکی از این‌ها را وارد کنید: "
            + ", ".join(CHAINS.keys())
        )
        return
    if not address.startswith("0x") or len(address) != 42:
        await update.message.reply_text(
            "آدرس قرارداد EVM معتبر به نظر نمی‌رسد. آدرس را دوباره بررسی کنید."
        )
        return
    if not can_scan(user_id):
        await update.message.reply_text(
            "سهمیه رایگان امروز شما تمام شده است. "
            "برای دسترسی حرفه‌ای از /plans استفاده کنید."
        )
        return

    await update.message.reply_text("در حال بررسی داده‌های بازار و امنیت قرارداد…")
    try:
        report = await scan_token(network, address)
        record_scan(user_id)
        await update.message.reply_text(report, disable_web_page_preview=True)
    except httpx.HTTPStatusError as exc:
        await update.message.reply_text(
            f"سرویس داده پاسخ مناسبی نداد (HTTP {exc.response.status_code}). بعداً تلاش کنید."
        )
    except Exception:
        log.exception("Scan failed")
        await update.message.reply_text(
            "در اجرای بررسی خطایی رخ داد. لطفاً بعداً دوباره تلاش کنید."
        )

async def grant(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not ADMIN_ID or update.effective_user.id != ADMIN_ID:
        await update.message.reply_text("این دستور فقط برای مدیر ربات است.")
        return
    if len(context.args) != 2:
        await update.message.reply_text("فرمت: /grant USER_ID DAYS")
        return
    try:
        target_id = int(context.args[0])
        days = max(1, min(int(context.args[1]), 365))
        premium_until[target_id] = datetime.now(timezone.utc) + timedelta(days=days)
        await update.message.reply_text(
            f"دسترسی حرفه‌ای برای کاربر {target_id} به مدت {days} روز فعال شد."
        )
    except ValueError:
        await update.message.reply_text("شناسه کاربر و تعداد روز باید عدد باشند.")

def main():
    if not BOT_TOKEN:
        raise RuntimeError("متغیر محیطی BOT_TOKEN تنظیم نشده است.")
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("id", user_id_cmd))
    app.add_handler(CommandHandler("plans", plans))
    app.add_handler(CommandHandler("scan", scan))
    app.add_handler(CommandHandler("grant", grant))
    log.info("Dex Guard AI is starting")
    app.run_polling()

if __name__ == "__main__":
    main()
