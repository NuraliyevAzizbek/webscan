# WebScan’ni koddan boshlab o‘rganish

WebScan ikkita asosiy yo‘lga ega. CLI ruxsat doirasi tekshirilgan bitta HTTP(S) javobini, kelishilgan TLS ulanishini yoki mahalliy HTML faylini tahlil qiladi. Workspace esa loyihalarni, hisobot importini, oflayn HTML navbatini va finding review jarayonini boshqaradi. Har ikkisi bir xil finding modeli, HTML tahlilchisi va hisobot formatlaridan foydalanadi.

## Repository xaritasi

| Joy | Vazifa |
| --- | --- |
| [`pyproject.toml`](pyproject.toml) | Versiya, Python talabi, dependency guruhlari, paket ma’lumotlari va `webscan` entry point. |
| [`src/webscan`](src/webscan) | Typer CLI, umumiy tahlil va ixtiyoriy Django workspace. |
| [`core`](src/webscan/core), [`modules`](src/webscan/modules), [`utils`](src/webscan/utils) | Ma’lumot modeli, transport, modul orkestratsiyasi, passiv tahlil va yordamchi parserlar. |
| [`integrations`](src/webscan/integrations), [`reporting`](src/webscan/reporting) | Tashqi manbalarni normallashtirish, hisobot, qamrov va taqqoslash. |
| [`workspace`](src/webscan/workspace) | Django/DRF servis, RBAC, SQLite, JavaScript dashboard, navbat va backup. |
| [`tests`](tests), [`tests/fixtures`](tests/fixtures) | Unit, regressiya, lokal HTTP/HTTPS, SQLite, API, CLI va Chromium fixture’lari. |
| [`.github/workflows`](.github/workflows), [`Dockerfile`](Dockerfile), [`compose.yaml`](compose.yaml) | Platformalararo CI va loopback container konfiguratsiyasi. |
| [`dist`](dist) | Mahalliy tarqatish fayllari, wheel, sdist va qamrov hisoboti. |

## 1. CLI’dan HTTP javobigacha

1. [`cli.py`](src/webscan/cli.py) dagi `app`, `MODULES` va `scan` funksiyasidan boshlang. Typer parametrlarni o‘qiydi, CLI konfiguratsiyaga qo‘llanadigan qiymatlarni tanlaydi, `_emit` formatga mos eksport qiladi. `inspect_html`, `sri`, `history`, `compare` va `report` mustaqil kirish yo‘llari.
2. [`core/config.py`](src/webscan/core/config.py) dagi `ScanConfig` va `load_config` bo‘sh yoki takroriy maydonlar, limitlar va origin doirasini tekshiradi. [`utils/url_validator.py`](src/webscan/utils/url_validator.py) dagi `normalize_url` va `http_origin` sxema, host va portni standart shaklga keltiradi.
3. [`core/http_client.py`](src/webscan/core/http_client.py) dagi `HTTPClient` Requests sessiyasini boshqaradi. Redirectlarni origin bo‘yicha cheklaydi, javob tanasini chunklarda oxirigacha yoki hajm chegarasigacha o‘qiydi va resursni yopadi. Muhitdan CA va proxy sozlamalari olinishi mumkin. `_AnonymousAuth` avtomatik netrc credential ishlatilishiga yo‘l qo‘ymaydi.
4. [`core/scanner.py`](src/webscan/core/scanner.py) dagi `run_scan` barcha tanlangan HTTP modullariga bitta kuzatilgan yakuniy javobni beradi. TLS alohida ulanishdan dalil oladi. Timeout, modul xatosi va uzilish `module_coverage` hamda `errors` ga tushadi.

## 2. Tahlil va finding modeli

| Fayl va asosiy klass yoki funksiya | Dalildan xulosaga o‘tish |
| --- | --- |
| [`modules/headers.py`](src/webscan/modules/headers.py), `SecurityHeadersScanner` | HSTS va CSP siyosati, framing, MIME sniffing va referrer sozlamalarini sarlavhalardan baholaydi. HTTP 5xx dagi tanilgan diagnostika izlarini alohida qayd etadi. |
| [`modules/cookies.py`](src/webscan/modules/cookies.py), `CookieSecurityScanner` | Cookie atributlari, domain/prefix, Secure va SameSite siyosatini tekshiradi. O‘chirish uchun yuborilgan cookie’ni ajratadi. |
| [`modules/response_policy.py`](src/webscan/modules/response_policy.py), `ResponsePolicyScanner` | Ko‘rilgan CORS, cache, Vary va Basic challenge sarlavhalaridan kuzatuv beradi. Origin o‘zgarishi va preflight uchun yangi so‘rov yuborilmaydi. |
| [`modules/tls.py`](src/webscan/modules/tls.py), `TLSSecurityScanner` | Kelishilgan TLS protokoli, cipher va ko‘rilgan sertifikatning ishonch, SAN, EKU, expiry va kalit belgilarini baholaydi. |
| [`modules/document.py`](src/webscan/modules/document.py), `DocumentParser`, `DocumentSecurityScanner` | HTML deklaratsiyalarini parse qiladi. Aralash kontent, forma yuborish manzili va usuli, generator va SRI metama’lumotlarini ko‘radi. |
| [`utils/integrity.py`](src/webscan/utils/integrity.py), `integrity_digests`, `verify_local_integrity` | SRI deklaratsiyasini parse qiladi. Mahalliy rejimda berilgan fayl baytlarini eng kuchli deklaratsiya qilingan digest algoritmiga qarshi tekshiradi. |

[`core/models.py`](src/webscan/core/models.py) dagi `Finding` bir dalilni ifodalaydi. `Status` tekshiruv natijasi, `Severity` daraja, `Confidence` dalilga ishonch. `finding_identity` va `deduplicate_findings` rule va subject orqali takroriy yozuvlarni ajratadi. `ScanReport` barcha natijalar, manba, vaqt, scope, xatolar va qamrovni birlashtiradi. [`core/risk.py`](src/webscan/core/risk.py) dagi `RULES` tavsiya va standart havolalarini, `risk_summary` ustuvorliklarni beradi. [`core/cvss.py`](src/webscan/core/cvss.py) dagi `score_vector` reviewer kiritgan Base vektorni hisoblaydi. [`core/standards.py`](src/webscan/core/standards.py) qisman OWASP va ASVS mappingini saqlaydi.

## 3. Import va hisobot

[`reporting/sources.py`](src/webscan/reporting/sources.py) dagi `ReportSource` va `REPORT_LOADERS` formatni parser bilan bog‘laydi. [`integrations/nmap_xml.py`](src/webscan/integrations/nmap_xml.py) dagi `load_nmap_report` tugallangan XML’dan host/portga oid kuzatuvlarni chiqaradi. [`integrations/zap_json.py`](src/webscan/integrations/zap_json.py) dagi `load_zap_report` alert metama’lumotlarini moslaydi. [`integrations/tool_reports.py`](src/webscan/integrations/tool_reports.py) dagi `load_nuclei_report`, `load_nikto_report`, `load_sslyze_report`, `load_whatweb_report` va `load_sqlmap_report` formatga xos validatsiya va manba chegaralariga ega. [`utils/report_input.py`](src/webscan/utils/report_input.py) takrorlangan JSON kalitlarini rad etadi.

[`reporting/scan_report.py`](src/webscan/reporting/scan_report.py) dagi `parse_scan_report`, `render_report` va `write_report` JSON, HTML, CSV va PDF oqimini boshqaradi. [`reporting/console_report.py`](src/webscan/reporting/console_report.py) Rich terminal ko‘rinishini beradi. [`reporting/history.py`](src/webscan/reporting/history.py) dagi `compare_reports` faqat mos targetlarni taqqoslaydi. Dalil yo‘qolganida qamrov to‘liq bo‘lmasa `UNVERIFIED_*` natijasini saqlaydi.

## 4. Workspace va Django

1. [`commands.py`](src/webscan/workspace/commands.py) dagi `_bootstrap` DB va key faylidan Django sozlamalarini tayyorlaydi. [`settings.py`](src/webscan/workspace/settings.py), [`wsgi.py`](src/webscan/workspace/wsgi.py) va [`apps.py`](src/webscan/workspace/apps.py) servis sozlamasi, WSGI ishga tushishi va signal ro‘yxatini belgilaydi.
2. [`models.py`](src/webscan/workspace/models.py) da `Project`, `Membership` va `Configuration` project egaligi, a’zolik, scope va oflayn profillarni saqlaydi. `Target` → `Scan` → `ScanModule`, `ScanError`, `Report` assessment tarixini beradi. `FindingRecord` review holatini, `FindingOccurrence` va `Evidence` baholashdagi kuchi hamda normallashtirilgan dalilni saqlaydi. `AssessmentJob` navbat, `AuditEvent` audit, `ReviewNotification` shaxsiy xabarnoma. [`migrations/`](src/webscan/workspace/migrations) dan o‘zgarishlar ketma-ketligini o‘qing.
3. [`access.py`](src/webscan/workspace/access.py) dagi `projects_for` va `targets_for` Django queryset’ini owner yoki aniq project a’zoligi bilan chegaralaydi. Session Django login orqali ochiladi, DRF session authentication yozish amallarida CSRF tekshiradi. [`middleware.py`](src/webscan/workspace/middleware.py) body o‘lchami va API v1 xato formatini, [`pagination.py`](src/webscan/workspace/pagination.py) sahifa limitini boshqaradi.
4. [`urls.py`](src/webscan/workspace/urls.py) legacy va v1 yo‘llarini bir xil view’larga yuboradi. [`views.py`](src/webscan/workspace/views.py) da `FindingList`, `FindingDetail` va `report_import` ni o‘qing. [`advanced_views.py`](src/webscan/workspace/advanced_views.py) a’zolik, asset, portfolio, audit, jobs va notification amallarini beradi. [`serializers.py`](src/webscan/workspace/serializers.py) input va javob maydonlarini, [`schema.py`](src/webscan/workspace/schema.py) OpenAPI tavsifini belgilaydi.
5. [`privacy.py`](src/webscan/workspace/privacy.py) dagi `identity` va `target_identity` HMAC bilan identifikator beradi. [`services.py`](src/webscan/workspace/services.py) importni normalizatsiya, scope, deduplikatsiya va tranzaksiya orqali SQLite’ga yozadi. [`audit.py`](src/webscan/workspace/audit.py) ID va holatlar asosida audit yozadi. [`analytics.py`](src/webscan/workspace/analytics.py) oldingi 30 kun uchun saqlangan occurrence’lardan risk dinamikasini hisoblaydi.
6. [`templates/`](src/webscan/workspace/templates) login va dashboard uchun HTML beradi. [`workspace.js`](src/webscan/workspace/assets/workspace.js) v1 API’ni chaqiradi, jadval, filtr, navigatsiya, mavzu va tilni boshqaradi. Dinamik qiymatlar matn sifatida qo‘shiladi. [`workspace.css`](src/webscan/workspace/assets/workspace.css) desktop/mobil ko‘rinish va fokus uslublarini belgilaydi.

## 5. Navbat, backup va yakuniy execution flow

- Oflayn job oqimi `jobs` endpointidan [`declarations.py`](src/webscan/workspace/declarations.py) dagi `minimize_capture` ga, keyin [`jobs.py`](src/webscan/workspace/jobs.py) dagi `enqueue` ga boradi. Worker `run_next` orqali SQLite’da atomar claim qiladi, scope va rolni qayta tekshiradi. [`job_runner.py`](src/webscan/workspace/job_runner.py) minimallashtirilgan HTML’dan natija oladi. `store_snapshot` report va findinglarni yozadi. UI ularni v1 API orqali ko‘rsatadi.
- Review oqimi `FindingDetail` → `FindingSerializer` → SQLite tranzaksiyasi → `AuditEvent` → tegishli akkaunt uchun `ReviewNotification`. Birinchi o‘qish server vaqtini yozadi. A’zolik olib tashlansa, project yozuvlari shu foydalanuvchiga ko‘rinishi to‘xtaydi.
- CLI oqimi `webscan scan` → `ScanConfig` → `HTTPClient` → `run_scan` → `Finding` → `ScanReport` → tanlangan renderer. Oflayn importer HTTP qadamidan o‘tmaydi va manba uchun xos parserdan boshlanadi.
- [`backup.py`](src/webscan/workspace/backup.py) dagi `create_backup`, `validate_backup`, `restore_backup` konsistent SQLite nusxasini tekshiradi va restore’ni yangi katalogga yozadi.

## 6. Kodni amalda kuzatish

Avval `webscan modules` va `webscan config` buyrug‘ini bajaring. Keyin [HTTP client testi](tests/test_http_client.py) va [modul testlari](tests/test_passive_modules.py) bilan tahlilchiga beriladigan ma’lumotni kuzating. [Scan workflow](tests/test_scan_workflow.py) va [HTTPS fixture](tests/test_https_workflow.py) bilan real loopback oqimni, [import regressiyasi](tests/test_integrations.py) bilan manba formatini o‘rganing. [Workspace testlari](tests/test_workspace.py) dan migratsiya, cross-project authorization, ish navbati va backup ketma-ketligini ko‘ring. [Chromium smoke](tests/browser_smoke.py) UI, API, Chromium va haqiqiy SQLite’ni bitta smoke sinovida birlashtiradi. [Sinov qo‘llanmasi](TESTING.md)

### 0.7.0 polish

`ScanConfig.deadline`, `HTTPClient._remaining` va `run_scan` jurnalini o‘qing. Ular bitta kooperativ monotonic budjetdan foydalanadi. [`retention.py`](src/webscan/workspace/retention.py) dagi `preview` va `preview_backups` dry-run hisobini, [`jobs.py`](src/webscan/workspace/jobs.py) dagi `_enqueue` va `_finish` queue tranzaksiyasini, [`services.py`](src/webscan/workspace/services.py) dagi `store_snapshot` batch importni ko‘rsatadi. [Benchmark skripti](tests/benchmark_workspace.py) 2 000, 10 000 va 50 000 fixture findingni asosiy API importi orqali saqlaydi.

### 0.8.0 yakuniy oqim

`TLSSecurityScanner._phase_timeout` dagi vaqt hisobini `run_scan` dagi qamrov bilan birga ko‘ring. `retention_plan` va `retention_apply` CLI funksiyalari `workspace/retention.py` dagi `preview` va `apply` ga ulanadi. Birinchi oqim nomzodlarni hisoblaydi va token chiqaradi. Ikkinchi oqim owner paroli va tokenni tekshiradi, SQLite yozuv qulfida scope’ni qayta tasdiqlaydi, o‘chirishlarni audit bilan birga commit qiladi.
