# WebScan 1.0.0 — o‘rnatish va ishga tushirish

Bu release mahalliy himoyaviy tekshiruv va hisobot boshqaruvi uchun. Mavjud
bazangizni yoki kalitni o‘chirmang. Eski fayllaringiz o‘rniga arxivni yangi
katalogga ochib, avval backup oling. Schema mavjud 0.10.0 bilan mos; yangi
migratsiya yo‘q.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install ".[workspace,pdf]"
webscan version
webscan doctor
webscan workspace init
webscan workspace create-user analyst
webscan workspace serve --enable-local-lab
```

Eski workspace uchun `--db /eski/katalog/workspace.sqlite3` ishlating;
yonidagi original `.key` fayli ham kerak. Mavjud accountni qaytadan yaratmang.
Backup amali uchun `webscan workspace backup --help` orqali mavjud variantlarni
ko‘ring. Worker kerak bo‘lsa boshqa terminalda `webscan workspace work`.

## Bir bosqichli mahalliy skan

1. O‘zingizning localhost laboratoriya HTTP serveringiz ishga tushgan bo‘lsin.
2. Dashboard http://127.0.0.1:8766/ orqali login qiling.
3. Projects scope ro‘yxatiga aniq `http://127.0.0.1:8765` originini kiriting.
4. Targets bo‘limida aynan shu root originni WEB target sifatida saqlang.
5. Local lab → target ID → Run local assessment → tasdiqlash. Scan history’da
   avtomatik saqlangan hisobotni oching yoki yuklab oling.

Fixed portlar: 8443, 8444, 8765, 8767, 8768, 8769, 8770; dashboard portining
o‘zi chiqarib tashlanadi. Faqat literal IPv4 loopback root URL ishlaydi.
Self-signed HTTPS HTTP fetch trust error berishi mumkin; alohida CLI TLS
tekshiruvining mavjud trust konfiguratsiyasidan foydalaning. TLS tekshiruvini
o‘chirish yo‘q.

## Oflayn browser capture

```sh
webscan inspect-browser captured.html network.har --origin https://127.0.0.1:8770/ --format json -o browser.json
webscan workspace import-batch browser.json another.json --source webscan --target 1 --username analyst
```

Target ID o‘zingizda saqlangan targetga mos bo‘lishi kerak. Browser DOM/HAR
faylini o‘zingiz olasiz. Faqat to‘liq base64 body SRI uchun ishlatiladi;
oddiy matn yoki noaniq capture NOT VERIFIED/SKIPPED. HAR 16 MiB, DOM 5 MiB,
5000 entry bilan cheklangan. Brauzer avtomatik boshqarilmaydi. Import qilingan
dalil asl brauzer execution yoki exploit tasdig‘i emas. Raw capture’ni
maxfiy tuting.

## Qolgan tekshiruvlar

Nmap haqiqiy runtime, 1.0.0 macOS ARM/Windows, Docker va GitHub CI ushbu
muhitda bajarilmagan. To‘liq TLS enumeration, avtomatik arbitrary-target
external tool runner va dinamik brauzer execution ushbu release’da yo‘q.
Batafsil: [PENDING.md](PENDING.md), [RELEASE_VERIFICATION.md](RELEASE_VERIFICATION.md).
