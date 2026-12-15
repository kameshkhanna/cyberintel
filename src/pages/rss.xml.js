import rss from '@astrojs/rss';
import { getCollection } from 'astro:content';

export async function GET(context) {
  const articles = await getCollection(
    'research',
    ({ data }) => !data.draft
  );

  articles.sort(
    (a, b) => b.data.pubDate.valueOf() - a.data.pubDate.valueOf()
  );

  return rss({
    title: 'CyberIntel | Original Security Research',
    description:
      'Independent cybersecurity research, API security testing, vulnerability analysis and defensive security investigations.',
    site: context.site,
    items: articles.map((article) => ({
      title: article.data.title,
      description: article.data.description,
      pubDate: article.data.pubDate,
      link: `/research/${article.id}/`,
    })),
    customData: '<language>en-gb</language>',
  });
}
