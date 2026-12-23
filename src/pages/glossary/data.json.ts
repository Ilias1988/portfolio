import type { APIRoute } from 'astro';
import glossary from '../../data/glossary.json';

export const GET: APIRoute = () => new Response(JSON.stringify(glossary, null, 2), {
  headers: { 'Content-Type': 'application/json; charset=utf-8' },
});
