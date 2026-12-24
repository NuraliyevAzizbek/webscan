# WebScan 1.1.0 — integratsiyalar release

## Yangilash (macOS, Linux)

1. Mavjud 1.0.0 workspace xizmatlari va worker'ni Ctrl+C bilan to‘xtating. Eski workspace va kalitni saqlang; backup buyrug‘i parametrlarini `webscan workspace backup --help` orqali tekshiring.
2. Yangi arxivni alohida katalogga oching. Eski virtual muhitni ko‘chirmang.
3. Yangi katalogda:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ".[workspace,pdf,browser,audit,tls-lab]"
webscan version
webscan doctor
python -m pip check
```

Chromium uchun qo‘shimcha `python -m playwright install chromium`. Browser sandbox operatsion tizimda ishlashi shart. Python dependency va browser executable alohida o‘rnatiladi; `doctor` browser paketini tekshiradi, executable yoki sandboxni emas.

Yangi bo‘sh workspace uchun:

```sh
webscan workspace init
webscan workspace create-user analyst
webscan workspace serve --enable-local-lab
```

Oldingi workspace uchun barcha workspace buyruqlarida bir xil eski `--db` yo‘lini ishlating. SQLite fayli va shu katalogdagi workspace maxfiy kalitini alohida ajratmang. Yangi release schema o‘zgartirmaydi; oldingi nusxani ustidan yozmang. Worker kerak bo‘lsa ikkinchi terminalda `webscan workspace work`.

## Qo‘shilgan amaliy funksiyalar

- **Browser lab**: faqat o‘zingizning oldindan belgilangan loopback HTTP laboratoriyangiz. Root sahifa va bir xil origin'dagi belgilangan statik resurslar WebScan transportidan olinib, offline Chromium kontekstida render qilinadi. JS orqali hosil bo‘lgan DOM, SRI uchun aniq baytlar, saqlanadigan findinglar. Boshqa origin, POST, query, redirect va WebSocket'lar ruxsat etilmaydi; cookie/credential uzatilmaydi. 16 request, 4 MiB jami, 5–30 s. Bu OS darajasidagi network izolatsiyasi yoki to‘liq browser enforcement auditi degani emas.
- **SSLyze lab**: haqiqiy localhost HTTPS xizmatining TLS versiyalari, cipher suite va sertifikat deployment inventari, ixtiyoriy workspace import. Oldindan belgilangan HTTPS loopback portlarida ishlaydi, tashqi targetga umumiy integratsiya emas.
- **Dependency inventory**: joriy Python muhitidagi haqiqiy install qilingan paketlar, mavjud pip-audit/Trivy vulnerability JSON hisobotini normallashtirish. Faqat `--audit-env --confirm-advisory-query` bilan pip-audit tashqi advisory xizmatiga joriy paket nomi va versiyalarini yuboradi. Hech qanday avtomatik fix yo‘q. Advisory report dasturdagi zaif kodga real yetib borish mumkinligini isbotlamaydi; `--origin` operator ko‘rsatgan hisobot assotsiatsiyasi, host paketlarini masofadan aniqlamaydi.
- **Batch import**: Reports sahifasida bir formatdagi 10 ta faylgacha (8 MiB jami); CLI orqali 20 ta turli formatdagi report manifest bilan; har fayl mustaqil tekshiriladi, duplikat qayta saqlanmaydi.
- **Hisobotlar**: ichma-ich metama’lumotlar o‘qilishi, PDF'da finding bloki, dashboard table header va comparison bo‘sh natijasi, local execution provenance yaxshilandi.

## Buyruqlar

```sh
mkdir -p reports

# Oldingi o‘z localhost laboratoriyangiz 8765 portda ishlayotganida:
webscan browser-lab http://127.0.0.1:8765/ --confirm-local-lab --format json -o reports/browser-lab.json

# O‘z HTTPS laboratoriyangiz 8443 portda ishlayotganida:
webscan tls-lab https://127.0.0.1:8443/ --confirm-local-lab --format json -o reports/tls-lab.json

# Faol Python muhitidagi paket inventari (internetga so‘rov yubormaydi)
webscan dependencies --origin http://127.0.0.1:8765 --format json -o reports/dependencies.json

# O‘zingizda mavjud advisory/tool hisobotlari:
webscan dependencies --origin http://127.0.0.1:8765 --pip-audit-report reports/pip-audit.json --format json -o reports/pip-findings.json
webscan dependencies --origin http://127.0.0.1:8765 --trivy-report reports/trivy.json --format json -o reports/trivy-findings.json
```

Dashboard Local lab bo‘limida HTTP yoki Browser rejimini tanlash mumkin. Project allowlist target root origin'iga aniq mos bo‘lishi va role yetarli bo‘lishi kerak. Browser capture muvaffaqiyatsiz bo‘lsa, paket/binary, sandbox va mahalliy serverni tekshiring. Nmap 1.0.0 CLI saqlangan; u Mac'da foydalanuvchi tomonidan ijro qilingan va port natijasi import qilingan.

`reports/manifest.json` misoli (shu katalogga nisbatan yo‘llar):

```json
[
  {"source": "webscan", "path": "browser-lab.json"},
  {"source": "nmap", "path": "external/nmap-lab-001.xml"},
  {"source": "webscan", "path": "dependencies.json"}
]
```

```sh
webscan workspace import-manifest reports/manifest.json --target 1 --username analyst
```

Target ID 1 faqat misol, dashboarddagi to‘g‘ri target ID'ni tanlang. Browser/TLS scan URL va report formatlari haqidagi aniq variantlarni `--help` orqali tekshiring. TLS hisobotini CLI `--format json` bilan olsangiz, u normallashtirilgan WebScan JSON; originale SSLyze JSON emas.

## Qabul holati

Mahalliy TLS/HTTP, authorization, import va redaction testlari Linux/Python 3.12 da bajarildi. Playwright Python paketi o‘rnatilgan, lekin Chromium executable ushbu qurish muhitida yo‘q. Real Chromium/JS runtime testi alohida opt-in. pip-audit online advisory lookup bu muhitda amalga oshirilmadi. Docker, Windows, macOS 1.1.0 va GitHub Actions ijrosi tasdiqlanmagan. Tashqi operator tool hisobotlarini import qilish saqlangan; arbitrary remote faol tool orchestration, autentifikatsiyalangan crawler va exploit testlari bu release doirasida yo‘q. PENDING.md va RELEASE_VERIFICATION.md to‘liq chegaralarni ko‘rsatadi.
