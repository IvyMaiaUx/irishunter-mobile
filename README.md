# IrisHunter Mobile

> **Analise só app próprio ou autorizado.** Use em aplicativo seu, laboratório,
> app vulnerável de treino ou programa de bug bounty cujo escopo inclui o app.
> Não baixe, descompile ou teste app de terceiros fora de escopo.

Analisador estático de pacotes móveis (APK/IPA) em Next.js: você envia o
arquivo e ele audita o pacote sem executar o app.

## O que analisa

- Manifesto Android: permissões perigosas e componentes exportados
- Deep links e risco de sequestro de scheme
- Segredos embutidos, endpoints e URLs no código e nos assets
- Buckets Firebase/S3 citados no pacote
- Hashes do arquivo (MD5/SHA-1/SHA-256) e relatório em formato HackerOne
  para copiar, com os achados organizados por severidade

## Como rodar

```bash
npm install
npm run dev
```

Abre em `http://localhost:3003`. Envie o APK/IPA pela interface.

> O binário `apkeep.exe` que acompanhava a versão antiga foi removido: binário
> de terceiro não vai no repositório. Baixe o pacote do app pelos canais
> oficiais do programa e envie o arquivo pela interface.

## Limites honestos

- Análise estática: não substitui teste dinâmico em aparelho/emulador próprio
  nem validação manual do achado.
- Segredo encontrado no pacote precisa ser confirmado como válido e dentro do
  escopo antes de qualquer reporte; nunca teste credencial de terceiro.
- Projeto pessoal em evolução, sem garantia de cobertura de todos os formatos
  (APK dividido/XAPK pode exigir juntar o pacote antes).

## Licença

MIT — Isabelle Maia. Parte do ecossistema VexorSec.
