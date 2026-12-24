# WebScan 1.1.1 yakuniy tekshiruv · 2026-12-25

macOS arm64, Python 3.13.18. Pytest 309 passed, 0 skipped. Coverage alohida ijroda 78%. Pip check, Django check va migratsiya tekshiruvida xato yo‘q. CI Ruff E9,F butun src va tests uchun o‘tdi. Qo‘shimcha lint va format 44 fayl, mypy 6 fayl uchun o‘tdi. Bandit 29 past darajali signal berdi. Kengroq Ruff tekshiruvlari va Pillow advisory bo‘yicha [ochiq masalalar](PENDING.md) bor.

Lokal loopback bilan SSLyze va Chromium ishladi. Alohida Chromium sinovida vaqtinchalik API orqali 2000 fixture yozuvi, login, statistika, dalil, audit, ishni bekor qilish, tillar va mobil ko‘rinish tekshirildi. Mock testlar boshqa vositalarning jonli ijrosini tasdiqlamaydi.

Avval saqlangan HTTPS eksportlari qayta skanersiz solishtirildi. 5/5 HTTP 200, 129 sahifa natijasi, 29 guruh, 16 origin natijasi, 0 xato, 94.385 s. JSON, HTML, PDF va CSV bo‘yicha 145 yozuv va eksport qilingan dalillar mos. 23 ta konfiguratsiya kuzatuvi takrorlarni ham o‘z ichiga oladi. Shaxsiy fayllar distributivga kiritilmaydi.

[GitHub Actions 51659384389](https://github.com/NuraliyevAzizbek/webscan/actions/runs/51659384389) · `e97b05b` · 9/9. Ubuntu, Windows va macOS uchun Python 3.10/3.13 matritsasi, quality, extended-lab va Docker smoke o‘tdi. Chromium sandbox yoqilgan. Ubuntu tekshiruvida zarurat bo‘lsa faqat aniq executable uchun vaqtinchalik userns ruxsati beriladi. Python 3.10 da worker stdin uzatishi bitta communicate chaqiruvida bajariladi.

Yakuniy lokal takrorlashda 309/309 test o‘tdi (19.46 s). Lokal HTTP javobidan PDF, CSV va HTML yaratildi. pip check muvaffaqiyatli, pip-audit esa 55 tashqi paket orasida bitta [Pillow advisory](SECURITY.md#pillow-1300) topdi. [MIT litsenziyasi](LICENSE) tasdiqlangan. Wheel va sdist tarkibidagi LICENSE repozitoriydagi nusxa bilan baytma-bayt tekshiriladi. Ommaviy nashr tasdiqlanmagan. `dist/release-final-1.1.1/` ichidagi RELEASE_NOTES.md da yig‘ish uchun ishlatilgan Git daraxti ko‘rsatiladi. Tag yaratishdan oldin aynan shu daraxtning commitida barcha 9 ta CI vazifasi o‘tishi shart.

## Tarixiy natijalar · 1.1.0 va undan oldingi versiyalar

# WebScan 1.1.0 release verification

- Muhit: Linux x86_64 / Python 3.12.16.
- Yakuniy test: 231 passed, 1 skipped (Chromium real runtime), 1 pytest plugin deprecation warning; kod qamrovi 83% (child process to‘liq hisobga olinmaydi).
- Ruff scoped lint va format, Python 3.10 AST (87 files), Node dashboard syntax, Compose/CI YAML parse va pip check PASS.
- Real HTTP/HTTPS, SSLyze loopback TLS protocol/certificate, dependency inventory, dashboard import and role/scope regressions.
- Chromium executable yo‘q: real JS browser acceptance NOT TESTED; mediator real loopback HTTP, fixture RBAC va offline HAR/SRI tests.
- Online advisory lookup NOT TESTED, fixed launcher and supplied JSON validated; no package data transmitted.
- Mac/Windows 1.1.0, Docker/Compose va GitHub Actions runtime NOT TESTED. 1.0.0 Mac local lab va Nmap import user tomonidan tasdiqlangan.
- Sdist va undan wheel yig‘ildi; noneditable site-packages install, version/doctor/pip check, real Python inventory JSON/PDF export va 3 wheel smoke test PASS.
- Build va yakuniy sinov loglari dist/ katalogidagi artefaktlar bilan beriladi.

# WebScan 1.0.0 mahalliy release tekshiruvi

- Muhit: Linux x86_64 / Python 3.12.16.
- 214 test passed, skip yo‘q. Anyio pytest plugin’dan bitta deprecation warning.
- Kod qamrovi 85% (parent pytest coverage; spawned processlar to‘liq hisoblanmaydi).
- Haqiqiy loopback HTTP/HTTPS, strict deadline, local lab API scope/role va
  real subprocess orqali HTTP, sanitized SQLite scan importi regressiyalari o‘tdi.
- Offline HAR/DOM: base64 SRI match/mismatch, duplicate ambiguity, 206 partial,
  missing data, malformed/multipage capture, CORS observation.
- Authenticated batch import: permission denial, partial failure, duplicate.
- Ruff syntax/lint/format, Node.js dashboard va browser smoke syntax, pip check,
  Python 3.10 AST syntax (83 file) tekshiruvlari o‘tdi.
- Chromium wrapper bor, haqiqiy Chromium binary yo‘q; 1.0.0 dashboard actual
  browser rendering ushbu muhitda **NOT TESTED**.
- Nmap binary yo‘q, haqiqiy Nmap runtime **NOT TESTED** (fixture bo‘yicha testlar o‘tdi).
- macOS ARM, Windows, Python 3.10 runtime, Docker/Compose, GitHub Actions:
  1.0.0 **NOT TESTED**.
- Sdist va undan wheel yig‘ildi. Alohida virtual muhitda o‘rnatilgan wheel
  (site-packages): real local lab API, authenticated CLI process-isolated native
  scan, sanitized SQLite storage va batch dedup smoke PASS. pip check PASS.
- User ma’lumotlari, database, key, raw report, venv arxivga kiritilmagan.
