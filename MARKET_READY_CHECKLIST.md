# Market Ready Checklist

Use this before demos, pilots, or production launch.

## Product

- [ ] Replace seed/demo product data with verified vendor data.
- [ ] Add official source URL or source file for every product.
- [ ] Use the Source Registry tab for official vendor source lookup.
- [ ] Run `python catalog_refresh.py` or use Sources -> Market Refresh before data review.
- [ ] Review `outputs/catalog_refresh_candidates.json` and promote only exact verified rows.
- [ ] Confirm each hardware type has enough verified rows for the target market; aim for 25+ rows per category.
- [ ] Review every PDF-extracted product before saving it as verified.
- [ ] Set review status to Draft, Reviewed, Verified, or Rejected for every product.
- [ ] Check PDF extraction diagnostics for every uploaded RFP.
- [ ] Check RFP Bundle firewall Type-1/Type-2/Type-3/Type-4 recommendations.
- [ ] Test requirements with low, medium, and high sizing values.
- [ ] Confirm all-zero and under-specified requirements do not produce a recommendation.
- [ ] Export PDF, Excel, CSV, JSON, HTML, and Markdown reports successfully.

## Deployment

- [ ] Set the production `APP_PASSWORD` outside Git.
- [ ] Run `.\release_check.ps1 -Strict` and resolve every failure.
- [ ] Confirm Tesseract OCR and PyMuPDF4LLM layout extraction pass the strict gate.
- [ ] Optional: set `AUTO_REFRESH_SOURCES=1` for daily official-source candidate refresh.
- [ ] Deploy with Docker or Streamlit Cloud.
- [ ] Enable HTTPS.
- [ ] Add authentication before customer use.
- [ ] Set `APP_PASSWORD` or connect a real identity provider.
- [ ] Back up saved projects and product databases.
- [ ] Review the Audit tab after every database update.

## Legal And Trust

- [ ] Add company name, contact email, and support process.
- [ ] Add privacy policy if customers upload documents.
- [ ] Add terms/disclaimer for recommendation results.
- [ ] Avoid using vendor logos unless you have permission.
- [ ] Mark unverified records clearly.
- [ ] Do not auto-promote scraped candidate rows into final trusted ranking without evidence review.
- [ ] Store uploaded customer PDFs according to a written privacy and retention policy.

## Sales Demo

- [ ] Prepare one clean sample requirement PDF.
- [ ] Prepare one verified product database.
- [ ] Prepare screenshots of dashboard, ranking, comparison, compliance matrix, and report exports.
- [ ] Practice a 5-minute demo flow.
