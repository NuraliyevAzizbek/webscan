# WebScan 0.9.0 — yangilash

Asl 0.8.0 loyihangizni o‘chirmang. Arxivni yangi katalogga oching. Virtual
muhit, database, key va oldingi hisobotlar arxivga kiritilmagan.

```sh
cd ~/Desktop/webscan-0.9.0
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "dist/webscan-0.9.0-py3-none-any.whl[workspace,pdf]"
webscan version
webscan doctor
mkdir -p reports/external
webscan nmap-lab --confirm-local-lab -o reports/external/nmap-lab-new.xml
```

Agar mavjud dashboard bazasidan foydalanmoqchi bo‘lsangiz, avval eski
server va worker’ni to‘xtating, eski versiyada backup yarating (HANDOVER.md).
So‘ng yangi versiyadagi har bir workspace buyrug‘iga eski bazaning to‘liq
yo‘lini `--db` orqali bering. 0.9.0 yangi schema migratsiyasi qo‘shmaydi.
Yangi importdagi ma’lum rule nomlari yaxshilandi; tarixiy yozuvlar avtomatik
qayta yozilmaydi.

Haqiqiy Nmap ijrosi Mac laboratoriyangizda tekshirilishi kerak.
Tashqi faol runner, servis versiyasi inventari va live dashboard scanning
ushbu relizda qo‘shilmagan. Qolgan ishlar PENDING.md da.
