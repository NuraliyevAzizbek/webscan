# O‘rnatish va ishga tushirish

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install "dist/webscan-0.8.0-py3-none-any.whl[workspace,pdf]"
webscan workspace init
webscan workspace create-user analyst
webscan workspace serve --port 8766
```

Windows PowerShell uchun faollashtirish komandasi `./.venv/Scripts/Activate.ps1`. Brauzerda `http://127.0.0.1:8766/` manzilidan foydalaning. `create-user` parolni yashirin prompt bilan oladi. Boshqa terminalda shu muhitni faollashtirib `webscan workspace work` ni ishlating. `--once` ko‘pi bilan bitta job bilan ishlaydi.

Standart SQLite yo‘li `webscan-workspace/workspace.sqlite3`. Boshqa joy uchun xizmatlar va boshqaruv komandalarida bir xil `--db PATH` ishlating. `init` yangi bazani va yonidagi maxfiy kalit faylini yaratadi. Mavjud bazada migratsiyani qo‘llaydi. 0.4.0 yoki 0.5.0 dan ko‘chirishdan oldin backup oling va writer protsesslarini to‘xtating. `serve` Django development serverini faqat loopback’da ishga tushiradi.

## Gunicorn va Compose bilan mahalliy ishga tushirish

Bu konfiguratsiya **NOT TESTED**. Docker mavjud Linux container muhitida build va smoke test kerak. Dashboard 10001 UID ostida ishlaydi, port standartda hostning `127.0.0.1` manziliga chiqariladi. Worker tarmoqsiz konteynerda, baza va kalit shared volume’da qoladi. WSGI startup migratsiya holatini tekshiradi. [Gunicorn ishga tushirish hujjati](https://gunicorn.org/run/).

```sh
docker compose build
docker compose run --rm dashboard webscan workspace init --db /data/workspace.sqlite3
docker compose run --rm dashboard webscan workspace create-user analyst --db /data/workspace.sqlite3
docker compose up -d
docker compose ps
```

Tashqi LAN yoki internet deploymenti **PENDING**. Uning TLS, secure cookie, login throttling va tashqi monitoring talablari [PENDING.md](PENDING.md) da.

## Zaxira va tiklash

```sh
webscan workspace backup webscan-backup
webscan workspace validate-backup webscan-backup --key webscan-workspace/workspace.sqlite3.key
webscan workspace restore webscan-backup restored --key webscan-workspace/workspace.sqlite3.key
webscan workspace init --db restored/workspace.sqlite3
```

Backup manifest va SQLite nusxasidan iborat. Original `.key` faylini alohida himoyalangan joyda saqlang. `validate-backup` kalitsiz format, SHA-256 va SQLite schema yaxlitligini tekshiradi, kalit bilan HMAC imzosini ham tasdiqlaydi. Restore original kalit bilan faqat yangi katalogga yozadi. Sessionlar invalid qilinadi va tiklangan nusxadagi faol joblar bekor qilinadi. Asl bazaga o‘tish qarori administratorga tegishli.

0.7.0 upgrade uchun servis va workerlarni to‘xtating, backup oling, keyin o‘sha DB bilan `workspace init` ni bajaring. Gunicorn WSGI factory mos migratsiya holatini talab qiladi. Docker/Compose lokal publish konfiguratsiyasi `127.0.0.1` manzilini ko‘rsatadi. Engine 28.0.0 dan eski versiyalarda bir L2 tarmog‘idagi hostlar localhost’ga e’lon qilingan portga yetib borishi mumkin. [Docker port publishing hujjati](https://docs.docker.com/engine/network/port-publishing/)

`webscan workspace retention-plan --project 1 --days 90 --backup webscan-backup` dry-run rejasini ko‘rsatadi. Ko‘rsatilgan backup kataloglari oldindan validatsiya qilinadi. Kalit nusxasi va asliyat ustida amallar operator tasdig‘iga bog‘liq.

## Tasdiqlangan SQLite retention

Oldin SQLite backup oling. Mahalliy CLI nusxalar ro‘yxati va o‘chirish nomzodlarini ko‘rsatadi.

```sh
webscan workspace retention-plan --project 1 --days 90
```

JSON’dagi candidate sonlarini tekshiring. Amal tasdiqlanganda `webscan workspace retention-apply --project 1 --confirm TOKEN` buyrug‘iga natijadagi `confirmation` qiymatini bering. Token 15 daqiqa amal qiladi. Buyruq loyiha egasining parolini yashirin prompt orqali so‘raydi. Candidate ID’lari o‘zgargan bo‘lsa, yangi reja talab qilinadi. Eng so‘nggi scan, saqlanadigan job’ga bog‘langan scan, o‘qilmagan xabarnoma va auditga bog‘liq yozuvlar himoyalanadi. Backup fayllari, kalit fayli, target va finding review yozuvlari bu amal doirasiga kirmaydi.
