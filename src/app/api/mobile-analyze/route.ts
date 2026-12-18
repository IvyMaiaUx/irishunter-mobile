import { NextRequest, NextResponse } from 'next/server';
import axios from 'axios';
import fs from 'fs';
import path from 'path';
import { auditarPacoteMobile, buscarMetadadosLoja } from '@/lib/mobile-analyzer';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const localApk = 'C:\\Users\\Ivy Maia\\Desktop\\apks\\dif.tech.plata.apk';
    if (fs.existsSync(localApk)) {
      const buffer = fs.readFileSync(localApk);
      const resultado = await auditarPacoteMobile('dif.tech.plata.apk', buffer);
      return NextResponse.json(resultado);
    }
    return NextResponse.json({ error: 'Nenhum APK local encontrado em Desktop/apks.' }, { status: 404 });
  } catch (err: any) {
    return NextResponse.json({ error: err.message }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  try {
    const contentType = req.headers.get('content-type') || '';

    // 1. Upload de Arquivo Direto (.apk, .xapk ou .ipa) via FormData
    if (contentType.includes('multipart/form-data')) {
      const formData = await req.formData();
      const file = formData.get('file') as File | null;

      if (!file) {
        return NextResponse.json({ error: 'Nenhum arquivo enviado.' }, { status: 400 });
      }

      const nomeArquivo = file.name;
      const arrayBuffer = await file.arrayBuffer();
      const buffer = Buffer.from(arrayBuffer);

      const resultado = await auditarPacoteMobile(nomeArquivo, buffer);
      return NextResponse.json(resultado);
    }

    // 2. Consulta por URL ou Link da Loja (Play Store / App Store / Link Direto)
    let body: any = {};
    try {
      const text = await req.text();
      if (text && text.trim().length > 0) {
        body = JSON.parse(text);
      }
    } catch {
      return NextResponse.json({ error: 'Corpo da requisição JSON inválido.' }, { status: 400 });
    }

    const rawInput = (body.url || body.identificador || '').trim();
    if (!rawInput) {
      return NextResponse.json({ error: 'Envie um arquivo, link ou Package ID para auditar.' }, { status: 400 });
    }

    // 2.1 Se for um link HTTP direto apontando para um binário .apk/.xapk/.ipa
    if (/^https?:\/\/.*\.(apk|xapk|ipa)(\?.*)?$/i.test(rawInput)) {
      try {
        const res = await axios.get(rawInput, {
          responseType: 'arraybuffer',
          timeout: 45000,
          headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
        });
        const nome = rawInput.split('/').pop()?.split('?')[0] || 'aplicativo.apk';
        const buffer = Buffer.from(res.data);
        const resultado = await auditarPacoteMobile(nome, buffer);
        return NextResponse.json(resultado);
      } catch (e: any) {
        return NextResponse.json({ error: `Falha ao baixar o arquivo da URL direta: ${e.message}` }, { status: 400 });
      }
    }

    // 2.2 Se for Package ID ou link da Loja (Google Play Store ou App Store)
    const meta = await buscarMetadadosLoja(rawInput);
    if (!meta.sucesso) {
      return NextResponse.json({ error: meta.erro || 'Falha ao identificar app na loja.' }, { status: 400 });
    }

    // Tenta baixar via espelho oficial
    const mirrors = meta.downloadUrls || (meta.downloadUrl ? [meta.downloadUrl] : []);
    let bufferBaixado: Buffer | null = null;
    let ultimoErro = '';

    for (const mirror of mirrors) {
      try {
        const res = await axios.get(mirror, {
          responseType: 'arraybuffer',
          timeout: 45000,
          headers: {
            'User-Agent': 'Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Mobile Safari/537.36',
          },
        });
        if (res.data && res.data.length > 50000) {
          bufferBaixado = Buffer.from(res.data);
          break;
        }
      } catch (err: any) {
        ultimoErro = err.message;
      }
    }

    if (bufferBaixado) {
      const resultado = await auditarPacoteMobile(`${meta.packageId || 'app'}.apk`, bufferBaixado);
      resultado.nomeApp = meta.nomeApp || meta.packageId;
      return NextResponse.json(resultado);
    }

    // Se o espelho direto não permitiu o download do binário (app protegido ou > 200MB)
    return NextResponse.json({
      metadadosApenas: true,
      info: meta,
      mensagem: `App ${meta.nomeApp || meta.packageId} localizado com sucesso. O espelho da loja limitou o download direto automático (${ultimoErro || 'arquivo grande'}). Baixe o APK e arraste para o campo de upload para análise completa de todas as linhas de código.`,
    });
  } catch (err: any) {
    console.error('[MobileAnalyze API] Erro:', err);
    return NextResponse.json({ error: `Erro na auditoria mobile: ${err.message}` }, { status: 500 });
  }
}
