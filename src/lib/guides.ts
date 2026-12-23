/** Keep cross-guide references readable until their destination is published. */
export function resolveGuideLinks(html: string, publishedIds: ReadonlySet<string>): string {
  return html.replace(
    /<a\b[^>]*\bhref="\/guides\/([^"?#]+)\/"[^>]*>([\s\S]*?)<\/a>/g,
    (anchor, slug: string, label: string) => publishedIds.has(slug) ? anchor : label,
  );
}
