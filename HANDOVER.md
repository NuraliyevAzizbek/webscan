# WebScan 1.1.1 topshirish qo‘llanmasi

Joriy holat [reliz tekshiruvi](RELEASE_VERIFICATION.md) va [README](README.md) da.

WebScan bir origindagi 1–20 sahifa javoblari va kelishilgan TLS ulanishini baholaydi, lokal HTML va SRI tahlil qiladi hamda yettita tashqi vosita hisobotini import qiladi. Ixtiyoriy Django workspace project, asset, finding, audit, risk trend, oflayn job va reportlarni SQLite’da boshqaradi. Ushbu reliz mahalliy foydalanish uchun mo‘ljallangan.

## Repozitoriy va arxitektura

| Yo‘l | Vazifa |
| --- | --- |
| `src/webscan/cli.py`, `core/`, `modules/`, `utils/` | Typer kirish nuqtasi, scope, HTTP/TLS transporti, beshta tahlilchi, finding va konfiguratsiya modellari. |
| `integrations/`, `reporting/` | Yettita oflayn import adapteri, manba yorlig‘i, Rich, JSON, CSV, HTML, PDF va taqqoslash. |
| `workspace/` | Django va DRF, v1 va legacy URL’lar, loyiha rollari, SQLite modellari, audit, notification, retention dry-run va oflayn navbat. |
| `workspace/assets/`, `templates/` | Dashboard, session login, API v1, til va tema tanlovi. |
| `tests/`, `.github/workflows/`, `dist/` | Unit/integration, real Chromium, benchmark va packaging. |

Kodni [LEARNING_GUIDE.md](LEARNING_GUIDE.md) bo‘yicha CLI → core transport → scanner → finding → reporting → workspace model → API/RBAC → worker → dashboard ketma-ketligida o‘qing. [Arxitektura](ARCHITECTURE.md)

## O‘rnatish va ishlatish

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install "dist/release-final-1.1.1/webscan-1.1.1-py3-none-any.whl[workspace,pdf]"
webscan doctor
webscan workspace init
webscan workspace create-user analyst
webscan workspace serve
```

Ikkinchi terminalda shu virtual muhitdan `webscan workspace work` ishlating. `--once` biror ishni olishga ko‘pi bilan bir urinish qiladi. API tavsifi `http://127.0.0.1:8766/api/v1/openapi.json`. Lokal laboratoriya uchun `webscan scan http://127.0.0.1:8765 --deadline 5 --format json`.

Windows’da `.venv/Scripts/Activate.ps1` orqali muhitni faollashtiring. [GitHub Actions 51659384389](https://github.com/NuraliyevAzizbek/webscan/actions/runs/51659384389) · `e97b05b` · 9/9. Docker smoke o‘tdi. Joylashtirish bo‘yicha [qo‘llanma](DEPLOYMENT.md) mavjud.

## Migratsiya va tiklash

Mavjud bazada upgrade vaqtida servis va workerlarni to‘xtating. Backup uchun yangidan yaratiladigan katalogni belgilang. Original key faylini alohida saqlang.

```sh
webscan workspace backup workspace-before-070
webscan workspace validate-backup workspace-before-070 --key webscan-workspace/workspace.sqlite3.key
webscan workspace init
webscan workspace restore workspace-before-070 restored --key webscan-workspace/workspace.sqlite3.key
webscan workspace init --db restored/workspace.sqlite3
webscan workspace retention-plan --project 1 --days 90 --backup workspace-before-070
```

Oxirgi ikki restore komandasi alohida recovery yo‘li. Restore mavjud DB’ni almashtirmaydi. 1.0.0 schema 0004 bilan mos. Retention dry-run tasdiq tokenini chiqaradi, API preview esa faqat project owneriga candidate sonlarini beradi. O‘chirish faqat egasi paroli bilan alohida CLI amali sifatida ishlaydi. Audit va finding tarixi uchun qaror qabul qilishda [PENDING.md](PENDING.md) mezonlaridan foydalaning.

## Development va QA

```sh
python -m pip install -e ".[dev,workspace,pdf,quality]"
python -m pip check
WEBSCAN_REQUIRE_LOOPBACK=1 python -m coverage run -m pytest -q -rs
python -m coverage report
python tests/benchmark_workspace.py
python -m build
```

Chromium smoke Node.js 22+ va Chromium/Chrome bilan vaqtinchalik katalogdan ishlatiladi. Sinov va quality komandalari [TESTING.md](TESTING.md) da.

## Ma’lum chegaralar va ochiq ishlar

HTTP deadline odatda kooperativ. Qat’iy rejimda alohida worker ishlaydi. Workspace import va oflayn HTML tahlilini boshqaradi. Lokal laboratoriya chegaralari [SECURITY.md](SECURITY.md) da. Ixtiyoriy URL web skani mavjud emas. [MIT litsenziyasi](LICENSE) tasdiqlangan. Pillow advisorysi ochiq. URL orqali web tekshiruv [v1.2.0 rejasida](ROADMAP.md). Tagdan avval commit daraxtini RELEASE_NOTES.md dagi Git tree bilan solishtiring.

0.10.0 yangi CLI imkoniyatlari va yangilash tartibi: [UPDATE_0.10.0.md](UPDATE_0.10.0.md).

1.0.0 yangiliklari, Local lab va batch import: [UPDATE_1.0.0.md](UPDATE_1.0.0.md).
