# Panduan singkat upload ke GitHub

## Lewat web (tanpa git)

1. Buka https://github.com/new
2. Repository name: `loaderx`  → **Create repository**
3. Klik **uploading an existing file**
4. Drag semua isi folder `LoaderX_CI` (termasuk folder `.github`)
   - Kalau `.github` tidak terbaca di file picker, buat filenya manual:
     **Add file → Create new file** → ketik nama
     `.github/workflows/build.yml` → paste isi file → Commit
5. **Commit changes**
6. Tab **Actions** → **Build LoaderX IPA** → **Run workflow**

## Lewat git (kalau ada git)

```bash
cd LoaderX_CI
git init
git add .
git commit -m "LoaderX CI"
git branch -M main
git remote add origin https://github.com/<USERNAME>/loaderx.git
git push -u origin main
```

## Setelah dapat IPA

Sign pakai ESign. Karena binary-nya sudah di-codesign di macOS,
`LC_CODE_SIGNATURE` sudah berisi blob lengkap dan ESign tinggal menimpa.

Kalau ESign masih bilang "ruang signature tidak cukup", naikkan
`slack` di `machosign.py` — tapi dengan codesign asli ini seharusnya
tidak perlu.
