# Cybersecurity glossary

An educational resource by Ilias Georgopoulos, featured in Projects with a Glossary navigation link. The index and all 172 term pages build statically with Astro; no external content service is needed at runtime.

## Content

- `src/data/glossary.json` holds six topics, definitions, complete article bodies and original dates.
- All 172 slugs were compared with the source index and all published term pages during import.
- Article text is preserved. Duplicate title/breadcrumb markup is removed for the new layout, HTML attributes are cleaned, and glossary links resolve on this site.
- The import does not constitute a technical content review. Original update dates remain visible.
- The public dataset contains no old source domain or source-site branding. The original backup is stored separately outside this repository.

## Features

- `/glossary/`: title/summary search, six topic filters and A-Z filtering. Filters are shareable through `q`, `topic` and `letter` URL parameters.
- `/glossary/<slug>/`: full term pages with update dates and cross-links.
- `/glossary/data.json`: downloadable portable dataset.
- `/sitemap-glossary.xml`: index plus every term; linked from the main sitemap index.
- Definitions and links render without client JavaScript. JavaScript progressively enables filtering.

## Update and validate

Edit `src/data/glossary.json` to maintain the reference. Preserve slugs so cross-links remain stable. Update a term's `updatedAt` only when its content changes. `exportedAt` records the import, not a technical content review.

```sh
npm ci
npm run check
npm run build
npm run preview
```

Verify search, topic/letter combinations, clear filters, empty results, direct filtered links, mobile navigation, a term page and the JSON download.

The existing GitHub Pages workflow deploys pushes to `main`. No DNS or hosting configuration changes are required.
