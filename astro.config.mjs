
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import fs from 'node:fs';

const isDev = process.env.NODE_ENV !== 'production';

export default defineConfig({
  output: 'static',
  integrations: [sitemap()],
  site: process.env.SITE_URL || 'https://cyberintel.cc',

  vite: {
    server: isDev
      ? {
          https: {
            key: fs.readFileSync('./certs/localhost-key.pem'),
            cert: fs.readFileSync('./certs/localhost.pem'),
          },
        }
      : {},
  },
});


