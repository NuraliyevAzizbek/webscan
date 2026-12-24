# WebScan yo‘l xaritasi

## v1.1.1 · amalga oshirilgan

- CLI bir sahifa yoki bir origindagi 1–20 URL bilan ishlaydi. Parallel rejim bitta javob tahlilini tezlashtirishga mo‘ljallangan.
- Terminal, JSON, HTML, CSV va PDF natijalariga modul vaqti, dalillar, qamrov va tarix orqali taqqoslash hamroh bo‘ladi. Formatlar tafsiloti [README](README.md) da.
- Django dashboard va REST API import, rollar, topilmalar, audit va oflayn HTML ishlarini boshqaradi. Ixtiyoriy URL uchun web skan mavjud emas.
- 309 lokal test. [GitHub Actions](https://github.com/NuraliyevAzizbek/webscan/actions/runs/51659384389) 9/9. Ubuntu, macOS va Windows, Python 3.10 va 3.13, Chromium, SSLyze, Docker va paket yig‘ilishi tekshirildi. Nashr qo‘lda boshqariladi.

## v1.2.0 · kelajakdagi taklif

Bu imkoniyatlar v1.1.1 tarkibiga kirmaydi. Muddat belgilanmagan.

1. Target egaligi, loyiha bo‘yicha ruxsat va vakolat muddatini tekshirish. SSRF himoyasi va tarmoq izolyatsiyasini mustaqil sinash.
2. Mavjud scanner bilan xavfsiz integratsiya va dashboard orqali tasdiqlangan URL hamda modullarni tanlash.
3. URL tekshiruvlarini fon vazifalari sifatida bajarish, jarayonni kuzatish va bekor qilish.
4. Reja asosida tekshiruvlarni boshlashdan oldin vakolatni qayta tekshirish.

Joriy cheklovlar [PENDING.md](PENDING.md) da.
