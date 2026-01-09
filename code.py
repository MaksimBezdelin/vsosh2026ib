import asyncio
import logging
from multiprocessing import Pool
import subprocess
import sqlite3
from datetime import datetime
import os

import nmap
import shodan
from scapy.all import sniff, IP, TCP, UDP

from aiogram import Bot, Dispatcher, F
from aiogram.types import Message, CallbackQuery, InlineKeyboardMarkup, InlineKeyboardButton
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage

from dotenv import load_dotenv

load_dotenv()

# ================== КОНФИГ ==================

BOT_TOKEN = os.getenv("BOT_TOKEN", "8512964138:AAEF3DSFqDgPC5RRcXfCDpwWNNCULqbAMHk")
SHODAN_KEY = os.getenv("SHODAN_KEY", "7DPqhYXmbs2as5Bf6GQko3XnL6FiRE0B")
ACCESS_KEY = "5643-8080-2473-4128"

NMAP_PATH = r"C:\Program Files (x86)\Nmap\nmap.exe"

logging.basicConfig(level=logging.INFO)
bot = Bot(token=BOT_TOKEN)
dp = Dispatcher(storage=MemoryStorage())


# ================== БАЗА ДАННЫХ ==================

conn = sqlite3.connect('scanner.db', check_same_thread=False)
cursor = conn.cursor()

cursor.execute('''
    CREATE TABLE IF NOT EXISTS authorized_users (
        user_id INTEGER PRIMARY KEY,
        username TEXT,
        authorized_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
''')

cursor.execute('''
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        target TEXT,
        scan_type TEXT,
        result TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
    )
''')
conn.commit()


def load_authorized_users():
    cursor.execute("SELECT user_id FROM authorized_users")
    return {row[0] for row in cursor.fetchall()}


AUTHORIZED_USERS = load_authorized_users()


# ================== FSM СОСТОЯНИЯ ==================

class ScanStates(StatesGroup):
    waiting_nmap = State()
    waiting_shodan = State()
    waiting_sniff_target = State()
    waiting_sniff_duration = State()


# ================== ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ==================

def check_authorized(user_id: int) -> bool:
    return user_id in AUTHORIZED_USERS


def add_authorized_user(user_id: int, username: str):
    cursor.execute(
        "INSERT OR IGNORE INTO authorized_users (user_id, username) VALUES (?, ?)",
        (user_id, username)
    )
    conn.commit()
    AUTHORIZED_USERS.add(user_id)


# --------- NMAP С УГЛУБЛЁННЫМ АНАЛИЗОМ ---------

def nmap_scan(target: str) -> str:
    try:
        # Адаптивный набор аргументов — сначала простой скан
        nmap_args = [
            NMAP_PATH,
            target,
            '-sV',           # Версии сервисов
            '-sC',           # Базовые скрипты (быстро)
            '-p1-1024',      # Только первые 1024 порта
            '-T4',           # Агрессивная скорость
            '--max-rtt-timeout=2000ms',  # Ограничение ожидания ответа
            '--host-timeout=60s',        # Максимум 60с на хост
            '--script-timeout=10s'       # NSE скрипты не >10с
        ]
        
        result = subprocess.run(
            nmap_args,
            capture_output=True,
            text=True,
            timeout=75,  # Общий лимит 75с
            bufsize=0
        )
        
        if result.returncode != 0:
            return f"❌ Nmap ошибка:\n{result.stderr[:1000]}"

        output = result.stdout

        # Добавляем анализ уязвимостей
        analysis = analyze_nmap_output(output)
        return output + "\n\n" + analysis

    except subprocess.TimeoutExpired:
        return "⚠️ Nmap: превышен таймаут (цель отвечает медленно). Попробуйте:\n• `-T3` вместо `-T4`\n• Меньше портов `-p-100`\n• Конкретный IP вместо домена"
    except FileNotFoundError:
        return f"❌ Nmap не найден: {NMAP_PATH}"
    except Exception as e:
        return f"❌ Nmap: {str(e)}"


def analyze_nmap_output(output: str) -> str:
    """Простой анализ вывода на CVE"""
    findings = []
    
    # Heartbleed
    if "ssl-heartbleed" in output.lower():
        findings.append("🔴 Heartbleed (CVE-2014-0160)")
    
    # EternalBlue
    if any(x in output.lower() for x in ["smb-vuln-ms17-010", "eternalblue"]):
        findings.append("🔴 MS17-010 EternalBlue (WannaCry)")
    
    # OpenSSH regreSSHion (2024)
    if "openssh" in output.lower() and any(v in output.lower() for v in ["8.9", "9.7"]):
        findings.append("⚠️ OpenSSH — проверьте CVE-2024-6387")
    
    # Apache Struts
    if "apache" in output.lower() and "struts" in output.lower():
        findings.append("⚠️ Apache Struts — известные RCE CVE")
    
    if findings:
        return f"🚨 **Найденные уязвимости:**\n" + "\n".join(findings)
    else:
        return "✅ Критичных уязвимостей в выводе не найдено"



# --------- SHODAN С АНАЛИЗОМ УЯЗВИМЫХ ПОРТОВ ---------

def shodan_scan(target: str) -> str:
    try:
        if not SHODAN_KEY or SHODAN_KEY == "YOUR_SHODAN_KEY":
            return "❌ Shodan API ключ не настроен"

        api = shodan.Shodan(SHODAN_KEY)
        host = api.host(target)

        output = f"🕵️ **SHODAN: {target}**\n"
        output += f"IP: `{host.get('ip_str', target)}`\n"
        output += f"🏢 Организация: {host.get('org', 'N/A')}\n"
        output += f"🌍 Страна: {host.get('country_name', 'N/A')}\n"
        output += f"📍 Город: {host.get('city', 'N/A')}\n"
        output += f"🔢 ASN: {host.get('asn', 'N/A')}\n\n"

        vuln_ports = [23, 21, 445, 3389]  # Telnet, FTP, SMB, RDP

        ports = {}
        vuln_findings = []

        for item in host.get('data', []):
            port = item.get('port', 0)
            ports[port] = ports.get(port, 0) + 1

            # Потенциально уязвимые порты
            if port in vuln_ports:
                vulns = item.get('vulns', {})
                vulns_list = list(vulns.keys()) if isinstance(vulns, dict) else vulns
                vuln_text = ", ".join(vulns_list) if vulns_list else "без указанных CVE"
                vuln_findings.append(
                    f"🔴 УЯЗВИМЫЙ ПОРТ: {port} ({vuln_text})"
                )

        output += "📈 Топ порты:\n"
        if ports:
            for port, count in sorted(ports.items(), key=lambda x: x[1], reverse=True)[:10]:
                output += f"  {port}: {count}x\n"
        else:
            output += "  Нет данных о портах.\n"

        if vuln_findings:
            output += "\n🚨 Найдены потенциальные уязвимости:\n"
            output += "\n".join(vuln_findings)
        else:
            output += "\n✅ Явных критичных портов (21/23/445/3389) с уязвимостями не обнаружено."

        return output.strip()

    except shodan.APIError as e:
        return f"❌ Shodan API ошибка: {e}"
    except Exception as e:
        return f"❌ Shodan ошибка: {e}"


# --------- SNIFF + ДЕТЕКТ SMBv1 / MS17-010 ---------

def sniff_scan(target: str, duration: int) -> str:
    try:
        # ФИЛЬТР УБИРАЕМ — ловим ВСЁ
        packets = sniff(
            timeout=duration,
            count=150,  # Больше пакетов
            store=1     # Сохраняем все
        )

        if not packets:
            return f"📦 Ничего не поймано за {duration}s\n⚠️ Проверьте: WiFi/проводное? VPN? Файрвол?"

        summary = f"📦 **Захвачено {len(packets)} пакетов** за {duration}s:\n\n"

        smb_v1_detected = False
        target_traffic = False

        for i, pkt in enumerate(packets[:40]):  # Больше пакетов анализируем
            if IP in pkt:
                src = pkt[IP].src
                dst = pkt[IP].dst
                proto = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "OTHER"
                layer = pkt.getlayer(TCP) or pkt.getlayer(UDP)
                sport = getattr(layer, 'sport', '?') if layer else '?'
                dport = getattr(layer, 'dport', '?') if layer else '?'

                summary += f"{i+1}. {src}:{sport} → {dst}:{dport} ({proto})\n"

                # Проверяем трафик к/от цели
                if target in [src, dst]:
                    target_traffic = True
                    summary += f"   🎯 ЦЕЛЬ ОБНАРУЖЕНА!\n"

                # SMBv1 детект (порт 445)
                if (sport == 445 or dport == 445) and TCP in pkt:
                    payload = bytes(pkt[TCP].payload) if pkt[TCP].payload else b""
                    if b"\xFFSMB" in payload[:10]:  # SMBv1 сигнатура
                        smb_v1_detected = True
                        summary += "   🚨 SMBv1 (EternalBlue risk)!\n"

        # Итог
        summary += "\n📊 **АНАЛИЗ:**\n"
        if target_traffic:
            summary += f"✅ Трафик цели `{target}` пойман\n"
        else:
            summary += f"⚠️ Цель `{target}` в трафике не найдена\n"

        if smb_v1_detected:
            summary += "🚨 SMBv1 обнаружен (MS17-010)\n"
        else:
            summary += "✅ SMBv1 не найден\n"

        return summary

    except PermissionError:
        return "❌ Нет прав на захват трафика!\n🔧 **Windows:** Запустите Discord/CMD от Админа\n🔧 **Linux:** `sudo python bot.py`"
    except Exception as e:
        return f"❌ Sniff: {str(e)}"

# ================== ХЕНДЛЕРЫ БОТА ==================

def main_menu_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(text="🔍 NMAP протоколы", callback_data="nmap"),
            InlineKeyboardButton(text="🕵️ SHODAN OSINT", callback_data="shodan")
        ],
        [InlineKeyboardButton(text="📦 SNIFF трафик", callback_data="sniff")],
        [InlineKeyboardButton(text="📋 История", callback_data="history")]
    ])


@dp.message(Command("start"))
async def start_handler(message: Message):
    user_id = message.from_user.id
    username = message.from_user.username or message.from_user.first_name

    if check_authorized(user_id):
        await message.answer(
            f"🔥 **СКАНЕР ПРОТОКОЛОВ** 🔥\n\nПривет, {username}! 👋\n\nВыберите тип сканирования:",
            reply_markup=main_menu_keyboard(),
            parse_mode="Markdown"
        )
    else:
        await message.answer(
            f"🔥 **СКАНЕР ПРОТОКОЛОВ** 🔥\n\nПривет, {username}! 👋\n\n"
            "🔐 **Для доступа отправьте ключ:**\n"
            "`0000-0000-0000-0000`\n\n"
            "💡 Получите ключ у **@MaxBezdelin**",
            parse_mode="Markdown"
        )


@dp.message(F.text == ACCESS_KEY)
async def grant_access(message: Message):
    user_id = message.from_user.id
    username = message.from_user.username or message.from_user.first_name

    if check_authorized(user_id):
        await message.answer("✅ Доступ уже активен!")
        return

    add_authorized_user(user_id, username)

    await message.answer(
        f"✅ **ДОСТУП ОТКРЫТ!** ✅\n\nДобро пожаловать, {username}! 🚀\n\nВыберите тип сканирования:",
        reply_markup=main_menu_keyboard(),
        parse_mode="Markdown"
    )


@dp.callback_query(F.data.in_(["nmap", "shodan", "sniff", "history"]))
async def authorized_callbacks(callback: CallbackQuery, state: FSMContext):
    if not check_authorized(callback.from_user.id):
        await callback.answer("🚫 Нет доступа! Отправьте ключ.", show_alert=True)
        return

    if callback.data == "nmap":
        await callback.message.edit_text(
            "🔍 **NMAP (углублённый)**\n\nВведите IP/домен:\n`scanme.nmap.org` | `8.8.8.8`",
            parse_mode="Markdown"
        )
        await state.set_state(ScanStates.waiting_nmap)

    elif callback.data == "shodan":
        await callback.message.edit_text(
            "🕵️ **SHODAN OSINT**\n\nВведите IP:\n`8.8.8.8` | `1.1.1.1`",
            parse_mode="Markdown"
        )
        await state.set_state(ScanStates.waiting_shodan)

    elif callback.data == "sniff":
        await callback.message.edit_text(
            "📦 **SNIFF трафик** (2 шага)\n\n"
            "1️⃣ Введите IP цели:\n`192.168.1.1` | `192.168.0.10`",
            parse_mode="Markdown"
        )
        await state.set_state(ScanStates.waiting_sniff_target)

    elif callback.data == "history":
        cursor.execute(
            "SELECT scan_type, target, timestamp FROM scans WHERE user_id=? "
            "ORDER BY id DESC LIMIT 8",
            (callback.from_user.id,)
        )
        rows = cursor.fetchall()

        if not rows:
            await callback.message.edit_text("📋 История пуста")
        else:
            history = "📋 **Последние сканы**:\n\n"
            for scan_type, target, ts in rows:
                history += f"🔸 **{scan_type.upper()}** `{target}`\n   _{ts}_\n\n"
            await callback.message.edit_text(history, parse_mode="Markdown")

    await callback.answer()


@dp.message(ScanStates.waiting_sniff_target)
async def sniff_target_handler(message: Message, state: FSMContext):
    if not check_authorized(message.from_user.id):
        await state.clear()
        return

    target = message.text.strip()
    await state.update_data(target=target)
    await message.answer(
        f"📦 Цель: `{target}`\n\n"
        "⏱️ Введите время в секундах (5–60):",
        parse_mode="Markdown"
    )
    await state.set_state(ScanStates.waiting_sniff_duration)


@dp.message(ScanStates.waiting_sniff_duration)
async def sniff_duration_handler(message: Message, state: FSMContext):
    if not check_authorized(message.from_user.id):
        await state.clear()
        return

    try:
        duration = int(message.text.strip())
        if duration < 5 or duration > 60:
            await message.answer("❌ Введите 5–60 секунд!")
            return

        data = await state.get_data()
        target = data['target']

        await message.answer(f"📦 Sniff `{target}` на {duration}с...", parse_mode="Markdown")

        # выносим sniff в отдельный процесс
        with Pool(1) as pool:
            result = pool.apply(sniff_scan, (target, duration))

        cursor.execute(
            "INSERT INTO scans (user_id, target, scan_type, result) VALUES (?, ?, ?, ?)",
            (message.from_user.id, f"{target} ({duration}s)", "sniff", result)
        )
        conn.commit()

        await message.answer(f"📦 **SNIFF: {target}**\n\n{result}", parse_mode="Markdown")
        await state.clear()

    except ValueError:
        await message.answer("❌ Введите число (5–60)!")
    except Exception as e:
        await message.answer(f"❌ Ошибка: {e}")
        await state.clear()


@dp.message(ScanStates.waiting_nmap)
async def handle_nmap(message: Message, state: FSMContext):
    if not check_authorized(message.from_user.id):
        await state.clear()
        return

    target = message.text.strip()
    await message.answer(f"🔄 NMAP {target}...", parse_mode="Markdown")

    with Pool(1) as pool:
        result = pool.apply(nmap_scan, (target,))

    cursor.execute(
        "INSERT INTO scans (user_id, target, scan_type, result) VALUES (?, ?, ?, ?)",
        (message.from_user.id, target, "nmap", result)
    )
    conn.commit()

    # Режем слишком длинный вывод
    if len(result) > 3800:
        cut_msg = result[:3700] + "\n\n...[output truncated]..."
    else:
        cut_msg = result

    await message.answer(
        f"🔍 **NMAP: {target}**\n```\n{cut_msg}\n```",
        parse_mode="Markdown"
    )
    await state.clear()


@dp.message(ScanStates.waiting_shodan)
async def handle_shodan(message: Message, state: FSMContext):
    if not check_authorized(message.from_user.id):
        await state.clear()
        return

    target = message.text.strip()
    await message.answer(f"🕵️ Shodan {target}...", parse_mode="Markdown")

    with Pool(1) as pool:
        result = pool.apply(shodan_scan, (target,))

    cursor.execute(
        "INSERT INTO scans (user_id, target, scan_type, result) VALUES (?, ?, ?, ?)",
        (message.from_user.id, target, "shodan", result)
    )
    conn.commit()

    if len(result) > 3900:
        result = result[:3900] + "\n\n...[output truncated]..."

    await message.answer(result, parse_mode="Markdown")
    await state.clear()



async def main():
    print("🚀 Сканер протоколов запущен!")
    print(f"📊 Загружено авторизованных пользователей: {len(AUTHORIZED_USERS)}")
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
