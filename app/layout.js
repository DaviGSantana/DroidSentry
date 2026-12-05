import Script from 'next/script';
import './globals.css';

export const metadata = { title: 'DroidSentry', description: 'Análise de aparelhos Android via USB' };

// Aplica o tema antes da primeira pintura da tela, para não piscar branco.
const theme = `(function(){try{var t=localStorage.getItem('ds-theme')||'auto';if(t==='auto')t=matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';document.documentElement.dataset.theme=t;}catch(e){document.documentElement.dataset.theme='light';}})();`;

export default function Layout({ children }) {
  return <html lang="pt-BR">
    <body>
      <Script id="ds-theme" strategy="beforeInteractive">{theme}</Script>
      {children}
    </body>
  </html>;
}
