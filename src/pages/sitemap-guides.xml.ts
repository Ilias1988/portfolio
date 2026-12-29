import { chapters, base, hubId } from '../data/kali/course';
import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';
import { sitemapResponse } from '../lib/sitemap';

export const GET: APIRoute = async ({ site }) => {
  const origin = site ?? new URL('https://ilias1988.me');
  const guides = await getCollection('guides', ({ data }) => !data.draft);
  const entries = guides.map(({ id, data }) => ({
    loc: new URL(`/guides/${id}/`, origin).href,
    lastmod: data.updatedAt ?? data.publishedAt,
  }));
  const hub = guides.find(g => g.id === hubId);
  if (hub) for (const chapter of chapters) {
    entries.push({ loc: new URL(base + chapter.slug + '/', origin).href, lastmod: hub.data.updatedAt ?? hub.data.publishedAt });
  }
  return sitemapResponse(entries);
};
