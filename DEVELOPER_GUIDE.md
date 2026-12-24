# Dasturchi qo‘llanmasi

## Kod yo‘llari

- CLI va modul tanlovi `src/webscan/cli.py`. Orkestratsiya, qamrov, timeout va bekor qilish `core/scanner.py` da.
- `modules/` bitta javob yoki TLS ma’lumotidan topilma chiqaradi. `core/risk.py` tanlangan rule’larni tasdiqlangan standart manbalariga bog‘laydi.
- `reporting/sources.py` CLI va Django uchun bitta offline importer reyestri. `reporting/scan_report.py` umumiy eksport hamda WebScan JSON validatsiyasi.
- `workspace/models.py` Django ORM entitylari. `services.py` importni normalizatsiya, maxfiylik, idempotence va tranzaksiya orqali saqlaydi. `privacy.py` URL va topilma identifikatorlari uchun kalitlangan hash yaratadi.
- `workspace/views.py` project ruxsatiga cheklangan querysetlar va REST proyeksiyasi. `templates/` va `assets/` haqiqiy API ma’lumotini DOM text node’lariga uzatadi.
- `workspace/migrations/` versiyalangan SQLite migratsiyalari. `workspace init` ularni qo‘llaydi.

Workspace faqat oddiy akkauntlar bilan ishlaydi. Test fixture’lari har safar vaqtinchalik SQLite bazasi va yangi akkauntlar yaratadi. Qolgan sifat tekshiruvlari [TESTING](TESTING.md) da ko‘rsatilgan.
