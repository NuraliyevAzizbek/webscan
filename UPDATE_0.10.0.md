# WebScan 0.10.0 — yangilash va ishlatish

0.9.0 asosida davom ettirilgan mahalliy reliz. Asl loyiha katalogingiz,
workspace bazangiz, kalit va hisobotlaringiz o‘zgartirilmagan. Arxivni yangi
katalogga oching.

```sh
cd ~/Desktop/webscan-0.10.0
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "dist/webscan-0.10.0-py3-none-any.whl[workspace,pdf]"
webscan version
webscan doctor
```

## Native skan va avtomatik saqlash

Mavjud oddiy skan komandasi saqlanadi. `--strict-deadline` tanlansa,
`--deadline` worker ishga tushishidan boshlab umumiy budjet bo‘ladi.
Tugallangan bosqichlar JSON checkpoint orqali saqlanadi. Worker hali
ishlayotgan bo‘lsa, parent protsess uni to‘xtatishga urinadi. OS jarayon
yaratishi, yakuniy cleanup va report eksporti budjetdan tashqari vaqt
olishi mumkin. Strict rejimda xom HTTP response qaytarilmaydi, shuning
uchun `--show-headers` ishlatilmaydi.

```sh
mkdir -p reports
webscan scan http://127.0.0.1:8765/ --deadline 10 --strict-deadline \
  --format json -o reports/native-scan.json
```

Workspace’da aynan shu URL uchun saqlangan target ID mavjud bo‘lsa,
quyidagi variant skan natijasini avtomatik bazaga import qiladi:

```sh
webscan scan http://127.0.0.1:8765/ --deadline 10 --strict-deadline \
  --workspace-target 1 --username analyst \
  --format json -o reports/native-scan.json
```

Target ID va username’ni o‘zingizning workspace qiymatlari bilan almashtiring.
Parol yashirin so‘raladi. Target URL (shu jumladan path/query) va ruxsat
mosligi ulanishdan oldin tekshiriladi. Natija filtrlanmagan JSON sifatida
mavjud privacy-aware importer’dan o‘tadi. Dashboard API orqali tarmoq
skanerlash qo‘shilmagan. Import muvaffaqiyatsiz bo‘lsa, avval eksport
qilingan hisobot saqlanadi.

## Eski bazadan foydalanish

Eski versiyadagi server va worker’ni to‘xtating. HANDOVER.md bo‘yicha
backup oling. 0.10.0 schema migratsiyasini qo‘shmaydi. Avvalgi workspace
bazasi va uning yonida joylashgan kalitni o‘z joyida qoldiring. Yangi
versiyadagi workspace server/worker va avtomatik import komandalarida
`--db` orqali mavjud ma’lumotlar bazasini aniq ko‘rsating.

## Nmap

0.9.0 dagi `nmap-lab` mahalliy laboratoriya CLI saqlangan. Ixtiyoriy target
port skaneri yoki faol tashqi vosita runner qo‘shilmagan. Nmap binari
ushbu Linux muhitida mavjud emas; mock regressiyalar ishlatiladi.

Dashboard’da Projects bo‘limidan scope tahrirlash, Scan history bo‘limidan
JSON natija yuklab olish qo‘shildi. API o‘zgarmagan.
