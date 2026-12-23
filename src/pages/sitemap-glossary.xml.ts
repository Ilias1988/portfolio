import type { APIRoute } from 'astro';
import glossary from '../data/glossary.json';
import { sitemapResponse } from '../lib/sitemap';

export const GET: APIRoute = ({ site }) => {
  const origin = site ?? new URL('https://ilias1988.me');
  return sitemapResponse([
    { loc: new URL('/glossary/', origin).href, lastmod: new Date(glossary.exportedAt) },
    ...glossary.terms.map(term => ({
      loc: new URL(`/glossary/${term.slug}/`, origin).href,
      lastmod: new Date(Math.max(Date.parse(term.updatedAt), Date.parse(glossary.exportedAt))),
    })),
  ]);
};
