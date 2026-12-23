# Security Guides

Guides are a separate public collection at `/guides/`. They cover practical tools, testing workflows and learning resources. Labs and Hack The Box write-ups retain their existing collections.

## Adding a guide

1. Append an entry to `src/data/guides.json` with a unique, stable `id` matching its URL slug. The schema in `src/content.config.ts` validates metadata.
2. Put images in `public/images/guides/<id>/` and use root-relative image URLs. Preserve original image files and accurate alt text. Set `coverWidth` and `coverHeight` to the original dimensions; they default to 1200 × 630 for existing entries.
3. Store reviewed, sanitized article HTML in `html`. Preserve tables, code, headings and anchor IDs. Never include scripts, event handlers, forms or embeds. If the source includes a contents section, preserve its `contents` anchor; the header shortcut appears only when that anchor exists.
4. Preserve original publication dates when migrating an existing article. A migration is not a technical review. Update dates when the article is revised.
5. References to other guides use `/guides/<id>/`. The renderer leaves their visible text in place until the destination is published, then makes the link active automatically.
6. Run `npm run check` and `npm run build`, then verify the article, images, tables and contents links on desktop and mobile.

The Guides index, homepage feature, RSS, `llms.txt` and sitemaps are generated automatically from published collection entries on every build. No manual index or feed updates are needed. GitHub Pages deploys pushes to `main` through the existing workflow.

The first imported article retains all its text except three approved removals of the former site's name. Its original cover and both inline images are copied byte for byte. Original source backups stay outside the repository. Related guides not yet imported remain plain text, so the public article has no links to unavailable local pages or the former source site.

Keep private material outside this public repository, including draft research and evidence images. Setting `draft` only excludes a guide from generated pages; it does not make repository contents private.
