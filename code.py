import asyncio
import logging
from multiprocessing import Pool
import subprocess
import sqlite3
from datetime import datetime
import os
import re
import pandas as pd
from io import BytesIO
import tempfile
import time

import shodan
from scapy.all import sniff, IP, TCP, UDP

from aiogram import Bot, Dispatcher, F
from aiogram.types import Message, CallbackQuery, InlineKeyboardMarkup, InlineKeyboardButton, FSInputFile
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

NMAP_PATH = r"C:\Program Files (x86)\Nmap\nmap.exe"  # Windows
# NMAP_PATH = "nmap"  # Linux/Mac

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

# ================== АВТОРИЗАЦИЯ ==================
def check_authorized(user_id: int) -> bool:
    return user_id in AUTHORIZED_USERS

def add_authorized_user(user_id: int, username: str):
    cursor.execute(
        "INSERT OR IGNORE INTO authorized_users (user_id, username) VALUES (?, ?)",
        (user_id, username)
    )
    conn.commit()
    AUTHORIZED_USERS.add(user_id)

# ================== 📊 EXCEL EXPORT ==================
async def export_scans_to_excel(user_id: int) -> tuple[str, str]:
    """Создает Excel файл с историей сканирований"""
    cursor.execute("""
        SELECT id, target, scan_type, timestamp, 
               CASE 
                   WHEN LENGTH(result) > 100 THEN SUBSTR(result, 1, 100) || '...' 
                   ELSE result 
               END as result_preview
        FROM scans 
        WHERE user_id = ? 
        ORDER BY timestamp DESC
    """, (user_id,))
    
    rows = cursor.fetchall()
    
    if not rows:
        df = pd.DataFrame(columns=['ID', 'Цель', 'Тип', 'Дата', 'Результат'])
    else:
        df = pd.DataFrame(rows, columns=['ID', 'Цель', 'Тип', 'Дата', 'Результат'])
    
    # Временный файл
    with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp_file:
        filename = tmp_file.name
        
        with pd.ExcelWriter(filename, engine='openpyxl') as writer:
            df.to_excel(writer, sheet_name='Сканирования', index=False)
            worksheet = writer.sheets['Сканирования']
            
            # Автоширина колонок
            for column in worksheet.columns:
                max_length = 0
                column_letter = column[0].column_letter
                for cell in column:
                    try:
                        if len(str(cell.value)) > max_length:
                            max_length = len(str(cell.value))
                    except:
                        pass
                adjusted_width = min(max_length + 2, 50)
                worksheet.column_dimensions[column_letter].width = adjusted_width
        
        return filename, f"scans_user_{user_id}_{int(time.time())}.xlsx"

# ================== NMAP ==================
def nmap_scan(target: str) -> str:
    try:
        nmap_args = [
            NMAP_PATH, target, '-Pn', '-sV', '-sC',
            '--script', 'vuln,exploit,http-*,ssh*,smb-vuln*,ssl-*,rdp-*,vnc-*,safe',
            '-p22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5432,5900,8080,8443',
            '-T3', '--script-args', 'unsafe=1', '--max-rtt-timeout=3000ms',
            '--host-timeout=180s', '--script-timeout=30s', '--max-parallelism', '50',
            '--open', '-n', '--stats-every=30s'
        ]
        
        result = subprocess.run(nmap_args, capture_output=True, text=True, timeout=240)
        if result.returncode != 0:
            return quick_nmap_scan(target)
        return result.stdout

    except subprocess.TimeoutExpired:
        return quick_nmap_scan(target)
    except FileNotFoundError:
        return f"❌ Nmap не найден: {NMAP_PATH}\n🔧 Установите: nmap.org/download.html"
    except Exception as e:
        return f"❌ Nmap: {str(e)}"

def quick_nmap_scan(target: str) -> str:
    try:
        args = [NMAP_PATH, target, '-Pn', '-sV', '-sC', 
                '--script', 'vuln,safe', '-p22,80,443,445,3389,21', '-T4', '-n']
        result = subprocess.run(args, capture_output=True, text=True, timeout=60)
        return result.stdout
    except:
        return f"⚠️ Быстрый скан {target} недоступен"

def analyze_nmap_output(output: str) -> str:
    findings = []
    output_lower = output.lower()
    
    # Специфичные для scanme.nmap.org
    if "openssh 6.6.1p1" in output_lower:
        findings.append("🔴 **КРИТИЧЕСКАЯ:** OpenSSH 6.6.1p1 CVE-2016-0777")
    
    if any(weak in output_lower for weak in ["ssh-dss", "diffie-hellman-group1-sha1", "arcfour"]):
        findings.append("⚠️ **СРЕДНЯЯ:** Устаревшие SSH алгоритмы")
    
    # Общие CVE
    critical = {
        r"ssl-heartbleed": "Heartbleed CVE-2014-0160 (RCE)",
        r"smb-vuln-ms17-010": "EternalBlue MS17-010 (WannaCry)",
        r"http-shellshock": "Shellshock CVE-2014-6271 (RCE)",
        r"vsftpd 2\.3\.4": "VSFTPD 2.3.4 BACKDOOR"
    }
    
    medium = {
        r"ssh-vuln-cve2018-15473": "SSH username enumeration CVE-2018-15473",
        r"http-vuln-cve2017-5638": "Apache Struts RCE CVE-2017-5638",
        r"http-csrf": "HTTP CSRF уязвимость"
    }
    
    for pattern, desc in critical.items():
        if re.search(pattern, output_lower):
            findings.append(f"🔴 **КРИТИЧЕСКАЯ:** {desc}")
    
    for pattern, desc in medium.items():
        if re.search(pattern, output_lower):
            findings.append(f"⚠️ **СРЕДНЯЯ:** {desc}")
    
    if findings:
        return f"```\n🚨 НАЙДЕНО УЯЗВИМОСТЕЙ ({len(findings)}):\n" + "\n".join(findings) + "\n```"
    return "✅ Критичных уязвимостей не найдено\n💡 NSE работает корректно!"

# ================== SHODAN ==================
def shodan_scan(target: str) -> str:
    try:
        if not SHODAN_KEY or SHODAN_KEY == "YOUR_SHODAN_KEY":
            return "❌ Shodan API ключ не настроен (.env)"

        api = shodan.Shodan(SHODAN_KEY)
        host = api.host(target)

        output = f"🕵️ **SHODAN: {target}**\n"
        output += f"🌐 IP: `{host.get('ip_str', target)}`\n"
        output += f"🏢 {host.get('org', 'N/A')}\n"
        output += f"🌍 {host.get('country_name', 'N/A')} | {host.get('city', 'N/A')}\n"
        output += f"🔢 ASN: {host.get('asn', 'N/A')}\n\n"

        vuln_ports = [21, 23, 445, 3389]
        ports, vulns_found = {}, []

        for item in host.get('data', []):
            port = item.get('port', 0)
            ports[port] = ports.get(port, 0) + 1
            
            if port in vuln_ports:
                vulns = item.get('vulns', [])
                vuln_text = ", ".join(list(vulns)[:3]) if vulns else "CVE?"
                vulns_found.append(f"🔴 Порт {port}: {vuln_text}")

        output += "📈 Топ порты:\n"
        for port, count in sorted(ports.items(), key=lambda x: x[1], reverse=True)[:10]:
            output += f"  • {port}: {count}x\n"

        if vulns_found:
            output += f"\n🚨 УЯЗВИМОСТИ ({len(vulns_found)}):\n" + "\n".join(vulns_found)
        else:
            output += "\n✅ Критичных портов не найдено"

        return output

    except shodan.APIError as e:
        return f"❌ Shodan API: {e}"
    except Exception as e:
        return f"❌ Shodan: {e}"

# ================== SNIFF ==================
def sniff_scan(target: str, duration: int) -> str:
    try:
        packets = sniff(timeout=duration, count=150, store=1)
        
        if not packets:
            return f"📦 Ничего за {duration}с\n⚠️ WiFi/VPN/Файрвол?"

        summary = f"📦 **{len(packets)} пакетов** ({duration}s):\n\n"
        smb_v1, target_hit = False, False

        for i, pkt in enumerate(packets[:40]):
            if IP in pkt:
                src, dst = pkt[IP].src, pkt[IP].dst
                proto = "TCP" if TCP in pkt else "UDP"
                sport = pkt[TCP].sport if TCP in pkt else "?"
                dport = pkt[TCP].dport if TCP in pkt else "?"

                summary += f"{i+1}. {src}:{sport} → {dst}:{dport} ({proto})\n"

                if target in [src, dst]:
                    target_hit = True
                    summary += f"   🎯 ЦЕЛЬ `{target}`!\n"

                if (sport == 445 or dport == 445) and TCP in pkt:
                    payload = bytes(pkt[TCP].payload)[:10] if pkt[TCP].payload else b""
                    if b"\xFFSMB" in payload:
                        smb_v1 = True
                        summary += "   🚨 SMBv1!\n"

        summary += "\n📊 ИТОГ:\n"
        summary += f"✅" if target_hit else "⚠️" + f" `{target}`\n"
        summary += f"🚨 SMBv1" if smb_v1 else "✅ SMBv1 clean"
        
        return summary

    except PermissionError:
        return "❌ Нет прав!\n**Win:** Админ\n**Linux:** sudo"
    except Exception as e:
        return f"❌ Sniff: {e}"

# ================== КЛАВИАТУРЫ ==================
def main_menu_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(text="🔍 NMAP протоколы", callback_data="nmap"),
            InlineKeyboardButton(text="🕵️ SHODAN OSINT", callback_data="shodan")
        ],
        [InlineKeyboardButton(text="📦 SNIFF трафик", callback_data="sniff")],
        [InlineKeyboardButton(text="📋 История", callback_data="history")]
    ])

def history_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="📊 Скачать Excel", callback_data="export_excel")],
        [InlineKeyboardButton(text="🔙 Назад", callback_data="back_to_menu")]
    ])

# ================== ХЕНДЛЕРЫ ==================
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
            f"🔥 **СКАНЕР ПРОТОКОЛОВ** 🔥\n\n🔐 **Ключ:** `{ACCESS_KEY}`\n\n💡 @MaxBezdelin",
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

@dp.callback_query(F.data.in_(["nmap", "shodan", "sniff"]))
async def scan_callbacks(callback: CallbackQuery, state: FSMContext):
    if not check_authorized(callback.from_user.id):
        await callback.answer("🚫 Нет доступа!", show_alert=True)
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
            "📦 **SNIFF трафик** (2 шага)\n\n1️⃣ Введите IP цели:\n`192.168.1.1`",
            parse_mode="Markdown"
        )
        await state.set_state(ScanStates.waiting_sniff_target)

    await callback.answer()

@dp.callback_query(F.data == "history")
async def history_callback(callback: CallbackQuery):
    if not check_authorized(callback.from_user.id):
        await callback.answer("🚫 Нет доступа!", show_alert=True)
        return

    cursor.execute("""
        SELECT scan_type, target, timestamp 
        FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 8
    """, (callback.from_user.id,))
    
    rows = cursor.fetchall()
    
    if not rows:
        await callback.message.edit_text(
            "📋 История пуста\n\n👇 Выберите действие:",
            reply_markup=history_keyboard()
        )
    else:
        history = "📋 **Последние сканы**:\n\n"
        for scan_type, target, ts in rows:
            history += f"🔸 **{scan_type.upper()}** `{target}`\n   _{ts}_\n\n"
        history += "\n👇 Выберите действие:"
        
        await callback.message.edit_text(
            history,
            reply_markup=history_keyboard(),
            parse_mode="Markdown"
        )
    
    await callback.answer()

@dp.callback_query(F.data == "export_excel")
async def export_excel_callback(callback: CallbackQuery):
    if not check_authorized(callback.from_user.id):
        await callback.answer("🚫 Нет доступа!", show_alert=True)
        return
    
    await callback.message.edit_text("📊 Генерирую Excel отчет...")
    
    try:
        filename, original_name = await export_scans_to_excel(callback.from_user.id)
        
        document = FSInputFile(filename)
        await callback.message.answer_document(
            document,
            caption="📊 **История сканирований (Excel)**\n\n✅ Все ваши сканы с результатами"
        )
        
        # Удаляем временный файл через 10 сек
        asyncio.create_task(cleanup_file(filename))
        
        await callback.message.edit_text(
            f"✅ **Excel отправлен!**\n\n📋 `{original_name}`\n\n🔙 Вернуться в меню:",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="🔙 Меню", callback_data="back_to_menu")]
            ]),
            parse_mode="Markdown"
        )
        
    except Exception as e:
        await callback.message.edit_text(f"❌ Ошибка Excel: {str(e)}\n\n🔙 Вернуться:")
        await callback.answer()

async def cleanup_file(filename: str):
    """Удаляет временный файл через 10 секунд"""
    await asyncio.sleep(10)
    try:
        os.unlink(filename)
    except:
        pass

@dp.callback_query(F.data == "back_to_menu")
async def back_to_menu(callback: CallbackQuery):
    await callback.message.edit_text(
        "🔥 **СКАНЕР ПРОТОКОЛОВ** 🔥\n\nВыберите тип сканирования:",
        reply_markup=main_menu_keyboard()
    )
    await callback.answer()

# ================== SCAN ХЕНДЛЕРЫ ==================
@dp.message(ScanStates.waiting_nmap)
async def handle_nmap(message: Message, state: FSMContext):
    if not check_authorized(message.from_user.id):
        await state.clear()
        return

    target = message.text.strip()
    await message.answer(f"🔄 NMAP `{target}`...", parse_mode="Markdown")

    with Pool(1) as pool:
        full_result = pool.apply(nmap_scan, (target,))

    cursor.execute(
        "INSERT INTO scans (user_id, target, scan_type, result) VALUES (?, ?, ?, ?)",
        (message.from_user.id, target, "nmap", full_result)
    )
    conn.commit()

    # Сообщение 1: NMAP вывод
    nmap_short = full_result.split('\n\n')[0][:3500]
    if len(nmap_short) > 3800:
        nmap_short = nmap_short[:3700] + "\n\n...[сокращено]..."
    
    await message.answer(
        f"🔍 **NMAP: {target}**\n```\n{nmap_short}\n```",
        parse_mode="Markdown"
    )

    # Сообщение 2: Уязвимости
    analysis = analyze_nmap_output(full_result)
    await message.answer(f"🚨 **Уязвимости:**\n\n{analysis}", parse_mode="Markdown")
    
    await state.clear()

@dp.message(ScanStates.waiting_shodan)
async def handle_shodan(message: Message, state: FSMContext):
    if not check_authorized(message.from_user.id):
        await state.clear()
        return

    target = message.text.strip()
    await message.answer(f"🕵️ SHODAN `{target}`...")

    with Pool(1) as pool:
        result = pool.apply(shodan_scan, (target,))

    cursor.execute(
        "INSERT INTO scans (user_id, target, scan_type, result) VALUES (?, ?, ?, ?)",
        (message.from_user.id, target, "shodan", result)
    )
    conn.commit()

    await message.answer(result, parse_mode="Markdown")
    await state.clear()

@dp.message(ScanStates.waiting_sniff_target)
async def sniff_target(message: Message, state: FSMContext):
    if not check_authorized(message.from_user.id):
        await state.clear()
        return

    target = message.text.strip()
    await state.update_data(target=target)
    await message.answer(
        f"📦 Цель: `{target}`\n\n⏱️ Секунд (5-60):",
        parse_mode="Markdown"
    )
    await state.set_state(ScanStates.waiting_sniff_duration)

@dp.message(ScanStates.waiting_sniff_duration)
async def sniff_duration(message: Message, state: FSMContext):
    if not check_authorized(message.from_user.id):
        await state.clear()
        return

    try:
        duration = int(message.text.strip())
        if not 5 <= duration <= 60:
            await message.answer("❌ 5-60 секунд!")
            return

        data = await state.get_data()
        target = data['target']

        await message.answer(f"📦 Sniff `{target}` {duration}с...")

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
        await message.answer("❌ Введите число!")
    except Exception as e:
        await message.answer(f"❌ Ошибка: {e}")
        await state.clear()

# ================== ЗАПУСК ==================
async def main():
    print("🚀 СКАНЕР ПРОТОКОЛОВ v2.2 + EXCEL EXPORT")
    print(f"📊 Авторизованных: {len(AUTHORIZED_USERS)}")
    print("✅ Готов к работе!")
    await dp.start_polling(bot)

if __name__ == "__main__":
    asyncio.run(main())
