# Contribuindo com o DroidSentry

Obrigado pelo interesse. Este documento explica como contribuir de forma útil e consistente.

## Antes de começar

- Abra uma **issue** descrevendo o que quer mudar e por quê. Para correções pequenas, um PR direto
  é bem-vindo, mas a issue ajuda a evitar trabalho duplicado.
- Verifique se a mudança já não existe em um PR aberto.

## Ambiente de desenvolvimento

```bash
git clone https://github.com/DaviGSantana/DroidSentry.git
cd DroidSentry
npm install
npm run iocs
npm run build
npm test
```

Requisitos: Windows 10+, Node.js 20+, Python 3.11+. Um aparelho Android com depuração USB é
necessário apenas para os testes que dependem de hardware.

## Regras do projeto

1. **Testes são obrigatórios.** Toda alteração em `lib/` precisa de um caso correspondente em `test/`.
   A suíte roda com `node:test` e não exige dependências externas.
2. **O núcleo é isolado.** Nenhum arquivo em `lib/` pode importar de `app/`. O núcleo precisa ser
   testável sem subir a interface.
3. **Ações destrutivas não têm retentativa.** Comandos que desinstalam, desativam, bloqueiam ou
   alteram DNS são executados **uma única vez**. Retentativa automática é permitida apenas para
   operações de leitura.
4. **Privacidade por padrão.** Nada sai da máquina sem ação explícita do usuário. A telemetria é
   opt-in e desligada por padrão.
5. **Sem segredos no repositório.** Chaves de API, seriais de aparelho e logs identificáveis não entram
   no Git.

## Estilo

- Código, nomes de função e mensagens de log em **inglês**.
- Interface, mensagens de erro voltadas ao usuário e documentação em **português**.
- Comentários explicam **por quê**, não **o quê**. O código já diz o que faz.
- Prefira funções pequenas e com uma responsabilidade clara.

## Commits

Mensagens no formato convencional, em inglês, no imperativo:

```
feat: add TCP retransmission ratio to hunt correlation
fix: ignore adb state transitions during authorization
docs: document local DNS configuration
```

Prefixos aceitos: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`.

## Pull requests

1. Atualize a branch com `main`.
2. Garanta que `npm test` e `npm run build` passam.
3. Descreva **o que** mudou e **por quê** no corpo do PR.
4. Referencie a issue relacionada (`Closes #123`).

## Segurança

Não publique falhas de segurança em issue pública. Escreva para `cyberdgsecurity20@proton.me`
com passos de reprodução e impacto. Ver [SECURITY.md](SECURITY.md).

## Código de conduta

Comportamento respeitoso e profissional. Nenhuma forma de discriminação, assédio ou ataque pessoal
é aceitável.
