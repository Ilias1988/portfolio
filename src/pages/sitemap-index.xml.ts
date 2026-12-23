import { getCollection } from 'astro:content';
import type { APIRoute } from 'astro';
import glossary from '../data/glossary.json';
import { latestDate, sitemapIndexResponse } from '../lib/sitemap';

const SITE_STRUCTURE_LAST_MODIFIED = new Date('2026-09-08T00:00:00.000Z');

export const GET: APIRoute = async ({ site }) => {
  const origin = site ?? new URL('https://ilias1988.me');
  const writeups = await getCollection('writeups', ({ data }) => !data.draft);
  const labs = await getCollection('labs', ({ data }) => !data.draft);
  const guides = await getCollection('guides', ({ data }) => !data.draft);
  const latestContentModified = latestDate(
    [
      ...writeups.map(({ data }) => data.updatedAt ?? data.publishedAt),
      ...labs.map(({ data }) => data.updatedAt ?? data.publishedAt),
      ...guides.map(({ data }) => data.updatedAt ?? data.publishedAt),
    ],
    SITE_STRUCTURE_LAST_MODIFIED,
  );

  return sitemapIndexResponse([
    { loc: new URL('/sitemap-pages.xml', origin).href, lastmod: latestContentModified },
    { loc: new URL('/sitemap-glossary.xml', origin).href, lastmod: new Date(glossary.exportedAt) },
    { loc: new URL('/sitemap-writeups.xml', origin).href, lastmod: latestContentModified },
    { loc: new URL('/sitemap-labs.xml', origin).href, lastmod: latestContentModified },
    ...(guides.length ? [{ loc: new URL('/sitemap-guides.xml', origin).href, lastmod: latestContentModified }] : []),
  ]);
};
