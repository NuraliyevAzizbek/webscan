# Foydalanuvchi qo‘llanmasi

## CLI

```sh
webscan modules
webscan config --file scope.json --target http://127.0.0.1:8765
webscan scan http://127.0.0.1:8765 --history reports --format json -o scan.json
webscan history reports
webscan report scan.json --format html -o scan.html
webscan inspect-html capture.html --origin https://example.test/
webscan sri local.js --integrity "$SRI_VALUE"
```

Skan vaqtida uzish so‘ralsa, tugallangan natijalar saqlanadi va exit code `130` qaytadi. `--history` yozuvi ixtiyoriy. Avvalgi JSON fayllarni `webscan compare old.json new.json` bilan taqqoslash mumkin.

## Workspace

1. [DEPLOYMENT](DEPLOYMENT.md) orqali mahalliy workspace yarating va akkaunt bilan kiring.
2. **Projects** bo‘limida loyiha yarating. Ixtiyoriy allowed origins ro‘yxati keyin **Settings** da tahrirlanadi.
3. **Targets** bo‘limida project ID, label va aniq URL ni kiriting. Bazada origin va kalitlangan identifikator saqlanadi.
4. **Reports** bo‘limida target ID va manba formatini tanlab, shu target hisobotini import qiling. Har upload 2 MiB va 2000 findinggacha. Ko‘p targetli fayllar rad etiladi.
5. **Findings** bo‘limida qidiruv va filtrlardan foydalaning. **Details** orqali tarixni ko‘ring, findingni acknowledge yoki resolve qiling. Yangi vaqti human review’dan keyin bo‘lgan takroriy import concern’ni reopened qiladi.
6. **Scan history** orqali scan ID larni oling. **Scan comparison** ikki snapshot holatini solishtiradi. **Reports** JSON, CSV, HTML yoki PDF yuklab beradi.

Workspace ko‘rsatgan severity va confidence import manbasiga tegishli. Dashboard metrikalari foydalanuvchining saqlangan yozuvlaridan olinadi.
