import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';
import { sitemapResponse } from '../lib/sitemap';

export const GET: APIRoute = async ({ site }) => {
  const origin = site ?? new URL('https://ilias1988.me');
  const guides = await getCollection('guides', ({ data }) => !data.draft);
  return sitemapResponse(guides.map(({ id, data }) => ({
    loc: new URL(`/guides/${id}/`, origin).href,
    lastmod: data.updatedAt ?? data.publishedAt,
  })));
};
