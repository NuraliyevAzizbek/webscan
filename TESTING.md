# Sinov qo‘llanmasi

```sh
python -m pip install -e ".[dev,pdf,workspace,quality]"
python -m pip check
python -m coverage run -m pytest -q -rs
python -m coverage report
ruff check --select E9,F63,F7,F82 src tests
ruff check --select E4,E7,E9,F,I src/webscan/workspace src/webscan/core/risk.py src/webscan/utils/report_input.py tests/test_workspace.py
ruff format --check src/webscan/workspace src/webscan/core/risk.py src/webscan/utils/report_input.py tests/test_workspace.py
mypy --follow-imports=silent src/webscan/workspace/privacy.py src/webscan/core/risk.py src/webscan/utils/report_input.py
```

Native HTTP va HTTPS testlari vaqtinchalik `127.0.0.1` socketlaridan foydalanadi. HTTPS fixture o‘z CA’si bilan mos va mos kelmaydigan sertifikatlarni tekshiradi. `WEBSCAN_REQUIRE_LOOPBACK=1` port ochish bloklanganini skip o‘rniga xato qiladi.

Workspace sinovlari Django test client, real SQLite, migratsiyalar, session va CSRF orqali authni tekshiradi. Fixture reportlari owner ajratish, import scope, review, deduplication va redaction uchun ishlatiladi. Tashqi vosita fixture’lari adapter sxemasini tekshiradi. Ular jonli tashqi tahlil ijrosi sifatida talqin qilinmaydi.

GitHub Actions sinovlari macOS, Linux va Windows matritsasi uchun sozlangan. Har bir release tekshiruvida real runner natijasi mavjud bo‘lgan platformalargagina tasdiq beriladi.

0.5.0 regressiyalari loyiha bo‘yicha rollar, a’zolikni olish, eskirgan authorization, scope o‘zgarishi, job bekor qilish, haqiqiy oflayn subprocess, timeout va process stop, redaction, CVSS vektorlari, standartlar, asset kuzatuvi, portfolio PDF/HTML/CSV/JSON, mavjud 0001 bazani yangilash va backup/restore’ni tekshiradi. Worker deadline testida sekin fixture subprocess ishlatiladi. Native HTTP/HTTPS integratsiya testlari esa real loopback ulanishlarini ishlatadi.

Docker/Compose Linux konteynerida ishga tushirish, ostidagi runtime dependency audit va ko‘p workerli stress testi PENDING jadvalida alohida kuzatiladi.

Chromium smoke uchun Node.js 22+ va Chrome yoki Chromium kerak. Zarur bo‘lsa `WEBSCAN_NODE` va `WEBSCAN_CHROME` orqali executable yo‘lini bering. Toza virtual muhitda o‘rnatilgan paket bilan loyiha katalogidan alohida vaqtinchalik katalogga o‘ting va `python /loyiha/tests/browser_smoke.py` ni bajaring. Skript SQLite fixture, Chromium profili va loopback server ishlatadi. 2 000 ta fixture finding importi, 100 qatorli pagination va HTML hisobot vaqtini bitta lokal o‘lchovda chiqaradi.

0.6.0 regressiyalari API v1 va legacy mosligi, OpenAPI yo‘llari, yangi endpointlar CSRF, deadline, risk acceptance, xabarnoma isolation va a’zolik revocation, project profillari, Nmap XML chegaralari, netrc himoyasi va HTML resurslarni qamrab oladi. Chromium benchmark 2 000 sintetik yozuvli API va SQLite oqimidan foydalanadi, tashqi targetga ulanmaydi. Dashboard’da risk trend, xabarnoma sahifasi va ikki til o‘zgarishi ham tekshiriladi.

## 0.7.0 parallel ijro va benchmark

Ikki alohida worker protsessi 12 ta jobni boshlash joyida overlap fixture bilan qayta ishlaydi. Har job uchun aynan bitta claim va completion audit, bitta report va tozalangan deklaratsiya tekshiriladi. Boshqa fixture worker’ni claimdan keyin keskin to‘xtatadi, lizing o‘tishini DB test vaqti bilan tezlashtiradi va recovery’ni tasdiqlaydi. Trickle HTTP real loopback sinovi `NOT_TESTED` va incomplete report qamrovini tekshiradi.

`python tests/benchmark_workspace.py` alohida vaqtinchalik SQLite bazasiga 2 000, 10 000 va 50 000 sintetik finding import qiladi. 2 000 finding bitta report upload limiti. Skript oxirgi 100 qatorli sahifa, filtered ro‘yxat, asset trend va bitta scan HTML eksportining bir martalik latency qiymatini chiqaradi. API Django test client orqali chaqiriladi.

## 0.8.0 yakuniy verifikatsiya

TLS deadline fixture DNS/connect fazasi tugagandan keyin qolgan vaqt nol bo‘lsa handshake boshlanmasligini va socket yopilishini tekshiradi. Retention testlari vaqtinchalik SQLite bazasida tasdiq, egasi paroli, boshqa ownerni rad etish, eskirgan plan va audit xatosida to‘liq rollback’ni tekshiradi. Sinovlar haqiqiy foydalanuvchi bazasini ishlatmaydi. Docker Engine mavjud bo‘lmagan hostda container build va startup **NOT TESTED**. GitHub Actions workflow konfiguratsiyasi tekshiriladi, runner natijasi alohida tasdiqlanadi.

## 0.9.0 qo‘shimcha regressiyalar

`tests/test_nmap_lab.py` da Nmap subprocessi mock orqali tekshiriladi: aniq lab
targeti, port ro‘yxati, timeout, to‘liq XML, scope’dan tashqari natija, XML'ni
almashtirmaslik, tasdiq talabi va terminal xato hisoblagichi.
Workspace CLI importi project role, autentifikatsiya va dedup fixture bilan tekshiriladi.
Nmap haqiqiy ijrosi bilan mock natijalarini aralashtirmang.

## 0.10.0 regressiyalar

`tests/test_isolated_deadline.py` real spawned child vaqtida checkpoint
yozgandan keyin bloklanganda oldingi topilmani saqlash va child crash’ini
xato sifatida ko‘rsatishni tekshiradi. `tests/test_scan_workflow.py`
mahalliy HTTP javob, bloklangan HTTP va validatsiya; HTTPS fixture’lari
strict va kooperativ rejimlarda haqiqiy mahalliy TLS ulanishini tekshiradi.
Simulyatsiya qilingan bloklangan DNS resolver ham haqiqiy child’da sinovlanadi. Workspace testlari exact target/role preflight, filtrlanmagan import va
deaktivatsiyalangan accountni qamrab oladi. Windows va macOS runtime
mustaqil tasdiqlanishi kerak.


## 1.0.0

1.0.0: `test_browser_capture.py` exact SRI match/mismatch, partial 206, ambiguous response, missing bytes, multi-page/malformed HAR va CLI CORS observation; workspace test real fixed loopback HTTP, disabled/non-owner/out-of-scope/path target rejection, cooldown, persisted scan; batch partial success va duplicate. Browser JS syntax bilan actual UI browser smoke alohida qayd qilinadi.

## 1.1.0

`tests/test_extended_integrations.py`: live Python package inventory, redacted pip-audit/Trivy parser, explicit advisory consent, bounded real loopback browser mediator, live SSLyze loopback HTTPS (optional package). Browser runtime uchun sandbox-capable Chromium o‘rnating va opt-in sinovni ishga tushiring:

```sh
python -m pip install ".[dev,pdf,workspace,browser,tls-lab,audit]"
python -m playwright install chromium
WEBSCAN_RUN_BROWSER=1 python -m pytest tests/test_extended_integrations.py -q -rs
```

CI extended-lab va non-root Compose smoke rejalashtirilgan; ijro holati RELEASE_VERIFICATION.md'da. Browser runtime opt-in sinovi oddiy muhitda skip bo‘lishi mumkin, bu muvaffaqiyatli browser ijrosi hisoblanmaydi.

## Ko‘p sahifali CLI

`python -m pytest -q tests/test_pages.py` bilan tekshiring. Mock sinovlari TLS va SSLyze chaqiruvlari sonini, ruxsat, timeout va umumiy muddatni tekshiradi. Jonli loopback HTTP sinovi GET tartibi, boshqa originga redirect bloklanishi, 302 va 404, parallel tahlil, dalillar, terminal, JSON va HTML eksportini tekshiradi. Ushbu sinovda tashqi tarmoqqa murojaat qilinmaydi.

## Passiv deklaratsiyalar

`python -m pytest -q tests/test_passive_rules.py` cookie, CORP, kesh, forma, meta, vaqt, eski JSON va korrelyatsiya chegaralarini tekshiradi. Ushbu faylda ZAP va Nuclei natijalari mock orqali beriladi.

Alohida lokal integratsiya sinovida HTTP serverga bitta GET yuborildi. O‘rnatilgan ZAP va Nuclei bilan CSP va nosniff bo‘yicha uch manba, referrer bo‘yicha ikki manba dalili kuzatildi. Sarlavhalari bor alohida xotiradagi javobda Nuclei hech qanday moslik qaytarmadi va SKIPPED olindi.

## Master regressiyasi · 2026-12-24

```sh
source .venv313-upgrade/bin/activate
export WEBSCAN_RUN_BROWSER=1 WEBSCAN_REQUIRE_LOOPBACK=1
python -m pytest -q -rs
python -m pip check
python -m coverage run -m pytest -q -rs
python -m coverage report
```

Boshlang‘ich 291 test. Yakuniy 305 passed, 0 skipped. Coverage 78% bo‘lib, alohida child process ijrosining barchasini qamramaydi. CI dagi Ruff va mypy tanlovlari o‘tdi. Django testlari vaqtinchalik bazaga migration qo‘llaydi. makemigrations --check --dry-run yangi migration talab qilmadi.

- Fixture va mock. tests/test_master.py dagi vaqt, deadline, scope, tasdiq, eskirgan qoida ID, CLI, redaction, HAR instance va mos kelmagan origin sinovlari. tests/test_workspace.py da o‘zga tenant 404, takroriy fayl 200, noto‘g‘ri origin 400 va erkin dalil saqlanmasligi.
- Jonli loopback. Ikki HTTP 200 sahifa va aynan ikki GET. Playwright, Nuclei va ZAP bilan 20 natija, 10 guruh, 0 xato. Bitta ZAP sessiyasi 14.856 s, Chromium jami 0.919 s, Nuclei jami 0.424 s. Bu vaqtlar ushbu sinovga xos.
- Haqiqiy lokal Nuclei alohida xotiradagi HTTP 200 javobda 11 ID qaytardi. Bu tashqi sayt testi emas. Haqiqiy mahalliy subprocess bekor qilish testi ham bajarildi.
- Tashqi URL, foydalanuvchining avvalgi HTTPS sayti, pip-audit advisory xizmati va production ma’lumotlar bazasi ishlatilmadi.

## 1.1.1 yakuniy audit

305 ta avvalgi testga 4 regressiya testi qo‘shildi. test_release_audit.py transport, XML va sirlarni niqoblashni, test_workspace.py takroriy importda bekor qilingan ruxsat va boshqa loyiha bilan chegarani tekshiradi.

```sh
python -m pip install ".[dev,pdf,workspace,tls-lab,browser,audit,quality]"
python -m playwright install chromium
WEBSCAN_RUN_BROWSER=1 WEBSCAN_REQUIRE_LOOPBACK=1 python -m pytest -q -rs
python -m pip check
```

CI asosiy matritsasidan test_tls_real_optional_lab va test_browser_runtime_opt_in chiqarilgan. Ular extended-lab vazifasida ishlaydi. Django tekshiruvi uchun DJANGO_SETTINGS_MODULE=webscan.workspace.settings, WEBSCAN_WORKSPACE_DB=:memory: va vaqtinchalik WEBSCAN_WORKSPACE_KEY bilan `python -m django check` hamda `python -m django makemigrations --check --dry-run` bajaring. Alohida `python tests/browser_smoke.py` lokal Chromium, Node va vaqtinchalik SQLite orqali dashboardni tekshiradi. Fixture natijalari tashqi sayt haqidagi dalil hisoblanmaydi.
