import JSZip from 'jszip';
import axios from 'axios';
import crypto from 'crypto';
import { parseAxmlManifest } from './axml-parser';
import {
  MobileAuditResult,
  MobileSecurityFinding,
  SecretItem,
  MalwareAnalysisResult,
  MalwareIndicator,
  PermissaoClassificada,
  DeepLinkItem,
  WebViewAuditItem,
  InsecureStorageAuditItem,
  SslPinningAudit,
} from './types';

// Dicionário de Permissões com Matriz de Risco e Relação com Malware
const DICIONARIO_PERMISSOES: Record<string, { nivel: 'CRÍTICA' | 'ALTA' | 'MÉDIA' | 'NORMAL'; categoria: string; motivo: string; malware: boolean }> = {
  'android.permission.BIND_ACCESSIBILITY_SERVICE': {
    nivel: 'CRÍTICA',
    categoria: 'Acessibilidade / ATS',
    motivo: 'Permite interceptar cliques, ler conteúdo de qualquer tela (incluindo bancos) e simular toques sem autorização. Principal vetor de Trojans Bancários.',
    malware: true,
  },
  'android.permission.SYSTEM_ALERT_WINDOW': {
    nivel: 'CRÍTICA',
    categoria: 'Overlay Attack',
    motivo: 'Permite sobrepor janelas e telas falsas por cima de aplicativos bancários abertos para roubar credenciais.',
    malware: true,
  },
  'android.permission.RECEIVE_SMS': {
    nivel: 'CRÍTICA',
    categoria: 'Interceptação 2FA',
    motivo: 'Permite interceptar códigos OTP/2FA enviados por bancos e serviços por SMS.',
    malware: true,
  },
  'android.permission.READ_SMS': {
    nivel: 'CRÍTICA',
    categoria: 'Interceptação 2FA',
    motivo: 'Permite ler todos os SMS e históricos armazenados no aparelho.',
    malware: true,
  },
  'android.permission.SEND_SMS': {
    nivel: 'CRÍTICA',
    categoria: 'Tarifação Fraudulenta / C2',
    motivo: 'Permite enviar SMS em segundo plano sem confirmação do usuário (taxação premium ou comando C2).',
    malware: true,
  },
  'android.permission.REQUEST_INSTALL_PACKAGES': {
    nivel: 'ALTA',
    categoria: 'Dropper / Loader',
    motivo: 'Permite ao app baixar e solicitar instalação de outros APKs fora da Play Store (comportamento clássico de dropper).',
    malware: true,
  },
  'android.permission.RECEIVE_BOOT_COMPLETED': {
    nivel: 'MÉDIA',
    categoria: 'Persistência',
    motivo: 'Inicia serviços automaticamente quando o dispositivo é reiniciado.',
    malware: true,
  },
  'android.permission.READ_CONTACTS': {
    nivel: 'ALTA',
    categoria: 'Espionagem / Exfiltração',
    motivo: 'Acesso total à lista de contatos para envio de spam ou exfiltração remota.',
    malware: true,
  },
  'android.permission.RECORD_AUDIO': {
    nivel: 'ALTA',
    categoria: 'Spyware / Microfone',
    motivo: 'Gravação de áudio do microfone em segundo plano.',
    malware: true,
  },
  'android.permission.CAMERA': {
    nivel: 'ALTA',
    categoria: 'Spyware / Câmera',
    motivo: 'Acesso à câmera para captura de fotos ou vídeo.',
    malware: false,
  },
  'android.permission.ACCESS_FINE_LOCATION': {
    nivel: 'ALTA',
    categoria: 'Rastreamento GPS',
    motivo: 'Acesso contínuo à localização precisa do usuário.',
    malware: false,
  },
  'android.permission.READ_PHONE_STATE': {
    nivel: 'MÉDIA',
    categoria: 'Device Fingerprint',
    motivo: 'Acesso ao IMEI, IMSI e estado das chamadas do aparelho.',
    malware: true,
  },
  'android.permission.INTERNET': {
    nivel: 'NORMAL',
    categoria: 'Rede',
    motivo: 'Comunicação básica com a internet.',
    malware: false,
  },
  'android.permission.ACCESS_NETWORK_STATE': {
    nivel: 'NORMAL',
    categoria: 'Rede',
    motivo: 'Verificação de conectividade WiFi/dados móveis.',
    malware: false,
  },
  'android.permission.WAKE_LOCK': {
    nivel: 'NORMAL',
    categoria: 'Sistema',
    motivo: 'Impede o processador de entrar em modo de suspensão.',
    malware: false,
  },
};

// Regras avançadas de segredos para Bug Bounty
const REGRAS_SEGREDO = [
  { tipo: 'OpenAI API Key', regex: /\b(sk-[a-zA-Z0-9_-]{32,})\b/g, severidade: 'CRÍTICA' as const, desc: 'Chave de API OpenAI hardcoded no app móvel' },
  { tipo: 'Anthropic Claude Key', regex: /\b(sk-ant-[a-zA-Z0-9_-]{32,})\b/g, severidade: 'CRÍTICA' as const, desc: 'Chave Anthropic hardcoded' },
  { tipo: 'Google Cloud / Gemini Key', regex: /\b(AIza[0-9A-Za-z\-_]{35})\b/g, severidade: 'ALTA' as const, desc: 'Chave Google Cloud / Firebase API Key exposta no binário' },
  { tipo: 'AWS Access Key ID', regex: /\b(AKIA[0-9A-Z]{16})\b/g, severidade: 'CRÍTICA' as const, desc: 'Credencial AWS IAM gravada diretamente no aplicativo' },
  { tipo: 'Stripe Secret Key', regex: /\b(sk_live_[0-9a-zA-Z]{24,})\b/g, severidade: 'CRÍTICA' as const, desc: 'Chave de produção Stripe exposta em código cliente' },
  { tipo: 'GitHub Token', regex: /\b(ghp_[0-9a-zA-Z]{36})\b/g, severidade: 'CRÍTICA' as const, desc: 'GitHub Personal Access Token' },
  { tipo: 'Telegram Bot Token', regex: /\b([0-9]{8,10}:[a-zA-Z0-9_-]{35})\b/g, severidade: 'ALTA' as const, desc: 'Token de Bot do Telegram (Comum em C2 de Malware ou Notificações)' },
  { tipo: 'JWT Bearer Token', regex: /\b(eyJ[a-zA-Z0-9_-]{15,}\.eyJ[a-zA-Z0-9_-]{15,}\.[a-zA-Z0-9_-]{10,})\b/g, severidade: 'ALTA' as const, desc: 'Token JWT fixo encontrado em bundle mobile' },
  { tipo: 'Slack Webhook', regex: /https:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]{8}\/B[a-zA-Z0-9_]{8}\/[a-zA-Z0-9_]{24}/g, severidade: 'ALTA' as const, desc: 'Webhook de canal interno do Slack' },
  { tipo: 'SendGrid API Key', regex: /\b(SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43})\b/g, severidade: 'ALTA' as const, desc: 'Chave SendGrid para envio massivo de e-mails' },
  { tipo: 'Mapbox Access Token', regex: /\b(pk\.eyJ1[a-zA-Z0-9_.-]{40,})\b/g, severidade: 'MÉDIA' as const, desc: 'Token público/privado de API Mapbox' },
];

const PLACEHOLDERS_OU_FALSOS = [
  'fake', 'dummy', 'example', 'placeholder', 'testkey', 'sample', 'xxxx', 'your_key',
  'secret_key', 'my_key', 'insert_here', 'mock', 'fakenexuskey'
];

function ehChaveFalsa(valor: string): boolean {
  const vLower = valor.toLowerCase();
  if (PLACEHOLDERS_OU_FALSOS.some((termo) => vLower.includes(termo))) return true;
  if (/(.)\1{7,}/.test(valor)) return true;
  return false;
}

const TERMOS_IGNORADOS_BUCKETS = ['test', 'example', 'dummy', 'sample', 'placeholder', 'demo', 'staging', 'myapp', 'my-app', 'project-id', 'default', 'bucket'];

function extrairFirebaseValido(url: string): string | null {
  try {
    const u = new URL(url);
    if (!u.hostname.endsWith('.firebaseio.com')) return null;
    const subdomain = u.hostname.replace('.firebaseio.com', '').toLowerCase();
    if (TERMOS_IGNORADOS_BUCKETS.includes(subdomain) || subdomain.length < 3) return null;
    return `https://${u.hostname}`;
  } catch {
    return null;
  }
}

function extrairS3Valido(url: string): string | null {
  try {
    if (url.startsWith('s3://')) {
      const bucket = url.replace('s3://', '').split('/')[0].toLowerCase();
      if (bucket && !TERMOS_IGNORADOS_BUCKETS.includes(bucket) && bucket.length > 2) {
        return `s3://${bucket}`;
      }
      return null;
    }
    const u = new URL(url);
    if (u.hostname.includes('.s3') && u.hostname.endsWith('.amazonaws.com')) {
      const parts = u.hostname.split('.');
      if (parts[0] === 's3' || parts[0].startsWith('s3-')) {
        const pathBucket = u.pathname.split('/')[1]?.toLowerCase();
        if (pathBucket && !TERMOS_IGNORADOS_BUCKETS.includes(pathBucket) && pathBucket.length > 2) {
          return `https://${u.hostname}/${pathBucket}`;
        }
        return null;
      }
      const bucket = parts[0].toLowerCase();
      if (!TERMOS_IGNORADOS_BUCKETS.includes(bucket) && bucket.length > 2) {
        return `https://${u.hostname}`;
      }
    }
    return null;
  } catch {
    return null;
  }
}

const DOMINIOS_SISTEMA_IGNORADOS = [
  'schemas.android.com',
  'schemas.google.com',
  'www.w3.org',
  'w3.org',
  'xmlpull.org',
  'apache.org',
  'github.com/google',
  'play.google.com',
  'itunes.apple.com',
  'app-measurement.com',
  'googleads.g.doubleclick.net',
  'crashlytics.com',
  'googletagmanager.com',
];

function ehEndpointValido(url: string): boolean {
  if (url.length < 10 || url.length > 150) return false;
  return !DOMINIOS_SISTEMA_IGNORADOS.some((d) => url.includes(d));
}

function mascararValor(valor: string): string {
  if (valor.length <= 8) return '****';
  return `${valor.slice(0, 4)}****${valor.slice(-4)}`;
}

// Extrai strings legíveis de buffers binários (DEX, AXML, Plist)
function extrairStringsLegiveis(buffer: Buffer, minLen = 5): string[] {
  const strings: string[] = [];
  let atual = '';
  for (let i = 0; i < buffer.length; i++) {
    const c = buffer[i];
    if (c >= 32 && c <= 126) {
      atual += String.fromCharCode(c);
    } else {
      if (atual.length >= minLen) {
        strings.push(atual);
      }
      atual = '';
    }
  }
  if (atual.length >= minLen) {
    strings.push(atual);
  }
  return strings;
}

// Pacotes de bancos monitorados por Trojans Bancários
const PACOTES_BANCOS_ALVOS: Record<string, string> = {
  'com.nu.production': 'Nubank',
  'com.itau': 'Banco Itaú',
  'br.com.bb': 'Banco do Brasil',
  'com.bradesco': 'Bradesco',
  'com.santander.app': 'Santander Brasil',
  'com.mercadopago.wallet': 'Mercado Pago',
  'com.intermedium': 'Banco Inter',
  'com.c6bank.app': 'C6 Bank',
  'br.com.caixa': 'Caixa Econômica Federal',
  'com.picpay': 'PicPay',
};

// Verifica ativamente se uma base do Firebase está aberta para o público
async function verificarFirebaseAberto(fbUrl: string): Promise<boolean> {
  try {
    const res = await axios.get(`${fbUrl}/.json?shallow=true`, {
      timeout: 3500,
      validateStatus: () => true,
      headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
    });
    if (res.status === 200 && res.data !== null && typeof res.data === 'object') {
      return true;
    }
  } catch {}
  return false;
}

export async function auditarPacoteMobile(
  nomeArquivo: string,
  buffer: Buffer
): Promise<MobileAuditResult> {
  const zip = await JSZip.loadAsync(buffer);
  const arquivos = Object.keys(zip.files);

  // 1. Hashes criptográficos instantâneos
  const md5 = crypto.createHash('md5').update(buffer).digest('hex');
  const sha1 = crypto.createHash('sha1').update(buffer).digest('hex');
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');

  // 2. Plataforma
  const ehIos = nomeArquivo.toLowerCase().endsWith('.ipa') || arquivos.some((a) => a.startsWith('Payload/'));
  const ehAndroid = !ehIos;
  const plataforma = ehIos ? 'iOS (IPA)' : 'Android (APK)';

  const achados: MobileSecurityFinding[] = [];
  const permissoes = new Set<string>();
  const endpoints = new Set<string>();
  const segredos: SecretItem[] = [];
  const segredosVistos = new Set<string>();
  const componentesExportados = new Set<string>();
  const urlSchemes = new Set<string>();
  const firebaseBuckets = new Set<string>();
  const s3Buckets = new Set<string>();

  // Módulos Especializados de Bug Bounty
  const deepLinksAuditados: DeepLinkItem[] = [];
  const webViewAudit: WebViewAuditItem[] = [];
  const armazenamentoInseguro: InsecureStorageAuditItem[] = [];
  let temCertificadosUsuario = false;
  let temPinningConfigurado = false;

  // Malware & Threat Indicators
  const indicadoresTrojan: MalwareIndicator[] = [];
  const tecnicasEvasao = new Set<string>();
  const bancosAlvosDetectados = new Set<string>();
  let dynamicCodeLoadingDetectado = false;
  let acessibilidadeDetectada = false;
  let overlayDetectado = false;
  let telegramC2Detectado = false;

  let packageId: string | undefined;
  let versao: string | undefined;
  let manifestXmlDecodificado: string | undefined;

  // 3. Análise Android (AndroidManifest.xml com AXML Parser Nativo)
  if (ehAndroid) {
    const manifestFile = zip.file('AndroidManifest.xml');
    if (manifestFile) {
      const manifestBuf = await manifestFile.async('nodebuffer');
      const axml = parseAxmlManifest(manifestBuf);

      if (axml.sucesso) {
        manifestXmlDecodificado = axml.xmlText;
        if (axml.packageId) packageId = axml.packageId;
        if (axml.versionName) versao = axml.versionName;
        axml.permissoes.forEach((p) => permissoes.add(p));

        if (axml.debuggable) {
          achados.push({
            id: 'AND-DEBUGGABLE',
            categoria: 'CONFIG',
            severidade: 'CRÍTICA',
            titulo: 'android:debuggable habilitado (Bug Bounty: RCE / Memória)',
            detalhe: 'O aplicativo foi compilado com depuração ativada. Atacantes locais ou via ADB podem conectar depuradores (jdb) e extrair dados da memória RAM ou injetar código em tempo de execução.',
            cwe: 'CWE-215',
            arquivo: 'AndroidManifest.xml',
          });
        }

        if (axml.allowBackup) {
          achados.push({
            id: 'AND-BACKUP',
            categoria: 'CONFIG',
            severidade: 'MÉDIA',
            titulo: 'Backup de aplicação ativado (allowBackup)',
            detalhe: 'Permite cópia de segurança dos dados privados do app e banco de dados SQLite via "adb backup" sem root.',
            cwe: 'CWE-538',
            arquivo: 'AndroidManifest.xml',
          });
        }

        // Componentes Exportados reais do manifesto AXML
        axml.componentesExportados.forEach((c) => {
          componentesExportados.add(`${c.tipo.toUpperCase()}: ${c.name}${c.permission ? ` [Perm: ${c.permission}]` : ''}`);
        });

        if (componentesExportados.size > 0) {
          achados.push({
            id: 'AND-EXPORTED-COMPONENTS',
            categoria: 'EXPORTED_COMPONENT',
            severidade: 'ALTA',
            titulo: `${componentesExportados.size} Componente(s) Exportado(s) sem Proteção Estrita`,
            detalhe: `Componentes expostos para outros apps: ${Array.from(componentesExportados).slice(0, 3).join(', ')}. Podem ser invocados por outros aplicativos no dispositivo para burlar autenticação ou disparar ações privilegiadas via IPC.`,
            cwe: 'CWE-926',
            arquivo: 'AndroidManifest.xml',
          });
        }

        // Deep Links estruturados reais do manifesto AXML
        axml.deepLinks.forEach((dl) => {
          urlSchemes.add(dl.scheme);
          const isCustom = dl.isCustomScheme;
          const statusVuln: 'SEQUESTRO_PROVAVEL' | 'CUSTOM_SCHEME_INSEGURO' | 'SEGURO' = isCustom
            ? 'CUSTOM_SCHEME_INSEGURO'
            : dl.autoVerify
            ? 'SEGURO'
            : 'SEQUESTRO_PROVAVEL';

          deepLinksAuditados.push({
            scheme: dl.scheme,
            host: dl.host,
            path: dl.path || dl.pathPrefix,
            autoVerify: dl.autoVerify,
            activityAlvo: dl.component,
            vulnerabilidade: statusVuln,
            detalhe: isCustom
              ? `Esquema customizado "${dl.scheme}://": Se este esquema for utilizado para callback de OAuth ou troca de tokens, qualquer app malicioso pode registrar o mesmo esquema e interceptar dados.`
              : dl.autoVerify
              ? 'App Link HTTPS seguro com validação de domínio via Digital Asset Links (autoVerify="true").'
              : 'Filtro de intent com HTTP/HTTPS sem android:autoVerify="true". Aplicativos maliciosos no dispositivo podem declarar o mesmo domínio e sequestrar os links clicados pelo usuário.',
            comandoTesteAdb: dl.testCommand,
          });
        });

        const temHijack = deepLinksAuditados.some((d) => d.vulnerabilidade === 'SEQUESTRO_PROVAVEL');
        if (temHijack) {
          achados.push({
            id: 'AND-DEEPLINK-HIJACK',
            categoria: 'CONFIG',
            severidade: 'ALTA',
            titulo: 'Deep Link Hijacking (Falta de autoVerify)',
            detalhe: 'O aplicativo intercepta URLs web mas não implementa Digital Asset Links (autoVerify="true"). Atacantes podem criar um app clone que sequestra o fluxo de autenticação do usuário.',
            cwe: 'CWE-926',
            arquivo: 'AndroidManifest.xml',
          });
        }
      } else {
        // Fallback de strings caso o AXML não seja padrão
        const manifestStrings = extrairStringsLegiveis(manifestBuf);
        const manifestTexto = manifestStrings.join(' ');
        const manifestLower = manifestTexto.toLowerCase();

        for (const str of manifestStrings) {
          if (/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}$/i.test(str) && !str.includes('android')) {
            packageId = str;
            break;
          }
        }

        for (const str of manifestStrings) {
          if (str.startsWith('android.permission.') || str.includes('permission')) {
            permissoes.add(str);
          }
        }
      }
    }
  }

  // 4. Análise iOS (Info.plist & ATS)
  if (ehIos) {
    const plistFile = arquivos.find((a) => a.endsWith('.app/Info.plist') || a === 'Info.plist');
    if (plistFile) {
      const plistBuf = await zip.file(plistFile)!.async('nodebuffer');
      const plistStrings = extrairStringsLegiveis(plistBuf);
      const plistTexto = plistStrings.join(' ');

      if (plistTexto.includes('NSAllowsArbitraryLoads')) {
        achados.push({
          id: 'IOS-ATS-BYPASS',
          categoria: 'NETWORK',
          severidade: 'ALTA',
          titulo: 'App Transport Security (ATS) Desativado',
          detalhe: 'NSAllowsArbitraryLoads habilitado no Info.plist permite requisições HTTP inseguras para qualquer host da internet.',
          cwe: 'CWE-319',
          arquivo: plistFile,
        });
      }

      for (const s of plistStrings) {
        if (s.length > 3 && s.length < 25 && /^[a-zA-Z0-9_\-]+$/.test(s) && plistTexto.includes('CFBundleURLSchemes')) {
          urlSchemes.add(s);
          deepLinksAuditados.push({
            scheme: s,
            autoVerify: false,
            vulnerabilidade: 'CUSTOM_SCHEME_INSEGURO',
            detalhe: `URL Scheme iOS "${s}://": Pode ser invocado por outros apps instalados para disparar ações ou pescar dados de redirecionamento.`,
            comandoTesteAdb: `xcrun simctl openurl booted "${s}://test"`,
          });
        }
      }

      plistStrings.forEach((s) => {
        if (s.startsWith('NS') && s.endsWith('UsageDescription')) {
          permissoes.add(s);
        }
      });
    }
  }

  // 5. Varredura Global Profunda: 100% de todos os DEX + Configurações + Assets
  const todosOsDex = arquivos.filter((a) => a.toLowerCase().endsWith('.dex'));
  const configsXml = arquivos.filter((a) => {
    const l = a.toLowerCase();
    return (
      l.endsWith('androidmanifest.xml') ||
      l.includes('network_security_config') ||
      l.includes('strings.xml') ||
      l.includes('info.plist') ||
      l.endsWith('.json') ||
      l.endsWith('.bundle') ||
      l.endsWith('.js')
    );
  });
  const outrosAssets = arquivos.filter((a) => a.includes('assets/') || a.includes('payload/')).slice(0, 50);

  const arquivosParaAuditoria = Array.from(new Set([...todosOsDex, ...configsXml, ...outrosAssets]));

  for (const arqNome of arquivosParaAuditoria) {
    try {
      const f = zip.file(arqNome);
      if (!f) continue;
      const buf = await f.async('nodebuffer');
      const stringsLegiveis = extrairStringsLegiveis(buf);
      const texto = stringsLegiveis.join('\n');
      const textoLower = texto.toLowerCase();

      // 5.1 BUG BOUNTY: SSL Pinning & Proxy Interception Audit
      if (textoLower.includes('<certificates src="user"') || textoLower.includes('src="user"')) {
        temCertificadosUsuario = true;
        achados.push({
          id: 'AND-USER-CERTS',
          categoria: 'NETWORK',
          severidade: 'ALTA',
          titulo: 'Confiança em Certificados de Usuário (<certificates src="user">)',
          detalhe: `O arquivo ${arqNome} autoriza certificados de CA instalados pelo usuário, permitindo interceptar e decodificar facilmente todo o tráfego HTTPS pelo Burp Suite sem precisar de root.`,
          cwe: 'CWE-295',
          arquivo: arqNome,
        });
      }

      if (texto.includes('CertificatePinner') || texto.includes('pin-set') || texto.includes('sha256/')) {
        temPinningConfigurado = true;
      }

      // 5.2 BUG BOUNTY: WebView Security Audit
      if (texto.includes('setJavaScriptEnabled(true)') || texto.includes('getSettings().setJavaScriptEnabled(true)')) {
        webViewAudit.push({
          arquivo: arqNome,
          problema: 'JavaScript Ativado na WebView (setJavaScriptEnabled)',
          risco: 'MÉDIA',
          detalhe: 'A WebView executa código JavaScript. Se carregar URLs dinâmicas ou parâmetros externos sem validação estrita de domínio, permite ataques de Cross-Site Scripting (XSS).',
          cwe: 'CWE-79',
        });
      }

      if (texto.includes('addJavascriptInterface')) {
        webViewAudit.push({
          arquivo: arqNome,
          problema: 'Bridge Nativa Exposta em WebView (addJavascriptInterface)',
          risco: 'ALTA',
          detalhe: 'Métodos Java nativos são expostos diretamente para o JavaScript do navegador. Permite que um script malicioso execute ações privilegiadas no aparelho.',
          cwe: 'CWE-749',
        });
        achados.push({
          id: 'AND-WEBVIEW-INTERFACE',
          categoria: 'CONFIG',
          severidade: 'ALTA',
          titulo: 'Bridge Nativa Exposta (addJavascriptInterface)',
          detalhe: `addJavascriptInterface encontrado em ${arqNome}. Pode permitir execução de métodos nativos a partir de conteúdo web manipulado.`,
          cwe: 'CWE-749',
          arquivo: arqNome,
        });
      }

      if (
        texto.includes('setAllowFileAccessFromFileURLs(true)') ||
        texto.includes('setAllowUniversalAccessFromFileURLs(true)') ||
        texto.includes('setAllowFileAccess(true)')
      ) {
        webViewAudit.push({
          arquivo: arqNome,
          problema: 'Acesso a Arquivos Locais Liberado (File Access)',
          risco: 'ALTA',
          detalhe: 'A WebView tem autorização para ler o sistema de arquivos local (/data/data/). Um arquivo HTML malicioso pode exfiltrar bancos SQLite e SharedPreferences privados.',
          cwe: 'CWE-200',
        });
      }

      // 5.3 BUG BOUNTY: Armazenamento Inseguro & Biometric Bypass
      if (texto.includes('MODE_WORLD_READABLE') || texto.includes('MODE_WORLD_WRITEABLE')) {
        armazenamentoInseguro.push({
          tipo: 'SHARED_PREFS_INSEGURO',
          severidade: 'ALTA',
          titulo: 'SharedPreferences Acessível por Outros Apps (MODE_WORLD_READABLE)',
          evidencia: 'Uso de MODE_WORLD_READABLE detectado',
          detalhe: 'Os arquivos de preferências salvos pelo app podem ser lidos por qualquer outro aplicativo instalado no celular da vítima.',
          arquivo: arqNome,
        });
      }

      // Detecção de Logging de Credenciais em Logcat
      if (texto.includes('Log.d(') || texto.includes('Log.v(') || texto.includes('Log.i(')) {
        if (
          textoLower.includes('password') ||
          textoLower.includes('token') ||
          textoLower.includes('bearer') ||
          textoLower.includes('api_key') ||
          textoLower.includes('authorization')
        ) {
          armazenamentoInseguro.push({
            tipo: 'LOG_VAZAMENTO',
            severidade: 'MÉDIA',
            titulo: 'Possível Vazamento de Dados Sensíveis no Logcat do Sistema',
            evidencia: 'Chamada a Log.d/Log.v com termos de autenticação',
            detalhe: 'Tokens ou credenciais podem estar sendo impressos no console do sistema operacional, acessíveis via "adb logcat".',
            arquivo: arqNome,
          });
        }
      }

      // Detecção de Biometric Local Auth Bypass
      if (
        (texto.includes('BiometricPrompt') || texto.includes('FingerprintManager') || texto.includes('KeyguardManager')) &&
        !texto.includes('setUserAuthenticationRequired(true)') &&
        !texto.includes('CryptoObject')
      ) {
        armazenamentoInseguro.push({
          tipo: 'BIOMETRIC_LOCAL_BYPASS',
          severidade: 'ALTA',
          titulo: 'Bypass de Autenticação Biométrica / Local (Sem CryptoObject)',
          evidencia: 'BiometricPrompt implementado sem validação criptográfica vinculada à Keystore',
          detalhe: 'O aplicativo verifica a biometria apenas na interface (frontend). Como as requisições para a API não exigem assinatura privada gerada pelo hardware seguro, a tela de biometria pode ser burlada com 1 linha de script Frida (hook no callback onAuthenticationSucceeded).',
          arquivo: arqNome,
        });
        achados.push({
          id: 'AND-BIOMETRIC-BYPASS',
          categoria: 'CONFIG',
          severidade: 'ALTA',
          titulo: 'Autenticação Biométrica sem Hardware Crypto (Bypass Local)',
          detalhe: `Implementação de biometria identificada em ${arqNome} sem CryptoObject vinculado. A autenticação pode ser burlada facilmente via instrumentação dinâmica.`,
          cwe: 'CWE-287',
          arquivo: arqNome,
        });
      }

      // 5.4 Secrets (Regras calibradas do IrisHunter)
      for (const regra of REGRAS_SEGREDO) {
        regra.regex.lastIndex = 0;
        let match;
        while ((match = regra.regex.exec(texto)) !== null) {
          const valor = match[1];
          if (valor && !segredosVistos.has(valor)) {
            if (ehChaveFalsa(valor)) continue;
            segredosVistos.add(valor);
            segredos.push({
              tipo: regra.tipo,
              valorMasc: mascararValor(valor),
              valor: valor,
              origem: arqNome,
              severidade: regra.severidade,
              descricao: regra.desc,
            });
            achados.push({
              id: `SEC-${Date.now().toString(36)}`,
              categoria: 'SECRET',
              severidade: regra.severidade,
              titulo: `${regra.tipo} Exposta`,
              detalhe: `Credencial encontrada no arquivo ${arqNome}.`,
              cwe: 'CWE-798',
              arquivo: arqNome,
            });
          }
        }
      }

      // 5.5 Endpoints e APIs
      const urlRegex = /https?:\/\/[a-zA-Z0-9][a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)+[a-zA-Z0-9_./?=&%-]*/g;
      let urlMatch;
      while ((urlMatch = urlRegex.exec(texto)) !== null) {
        const u = urlMatch[0];
        if (ehEndpointValido(u)) {
          endpoints.add(u);

          const fb = extrairFirebaseValido(u);
          if (fb) firebaseBuckets.add(fb);

          const s3 = extrairS3Valido(u);
          if (s3) s3Buckets.add(s3);
        }
      }

      // 5.6 RADAR DE MALWARE: Droppers & Dynamic Execution
      if (
        texto.includes('DexClassLoader') ||
        texto.includes('InMemoryDexClassLoader') ||
        texto.includes('PathClassLoader') ||
        texto.includes('dalvik.system.DexFile')
      ) {
        dynamicCodeLoadingDetectado = true;
      }

      // 5.7 RADAR DE MALWARE: Anti-Debug & Root Detection (Evasion)
      if (textoLower.includes('/system/bin/su') || textoLower.includes('/system/xbin/su') || textoLower.includes('superuser.apk')) {
        tecnicasEvasao.add('Checagem de Binário Root (su)');
      }
      if (textoLower.includes('frida-server') || textoLower.includes('gumjs') || textoLower.includes('libfrida')) {
        tecnicasEvasao.add('Detecção de Frida / Dynamic Instrumentation');
      }
      if (textoLower.includes('ro.kernel.qemu') || textoLower.includes('goldfish') || textoLower.includes('vbox86p')) {
        tecnicasEvasao.add('Detecção de Ambiente Virtual / Emulador');
      }

      // 5.8 RADAR DE MALWARE: Abuso de Acessibilidade
      if (
        texto.includes('AccessibilityService') ||
        texto.includes('AccessibilityNodeInfo') ||
        texto.includes('performAction(ACTION_CLICK)') ||
        texto.includes('getRootInActiveWindow')
      ) {
        acessibilidadeDetectada = true;
      }

      // 5.9 RADAR DE MALWARE: Overlay Attack
      if (texto.includes('TYPE_APPLICATION_OVERLAY') || texto.includes('SYSTEM_ALERT_WINDOW')) {
        overlayDetectado = true;
      }

      // 5.10 RADAR DE MALWARE: Telegram Bot C2
      if (texto.includes('api.telegram.org/bot') || texto.includes('sendMessage?chat_id=')) {
        telegramC2Detectado = true;
      }

      // 5.11 RADAR DE MALWARE: Alvos Bancários
      for (const [pkgBanco, nomeBanco] of Object.entries(PACOTES_BANCOS_ALVOS)) {
        if (texto.includes(pkgBanco)) {
          if (!packageId || !packageId.includes(pkgBanco)) {
            bancosAlvosDetectados.add(nomeBanco);
          }
        }
      }
    } catch {}
  }

  // 6. Teste Ativo de Nuvem (Firebase Live Check)
  for (const fb of Array.from(firebaseBuckets).slice(0, 3)) {
    const aberto = await verificarFirebaseAberto(fb);
    if (aberto) {
      achados.push({
        id: `MOB-FB-OPEN-${Date.now().toString(36)}`,
        categoria: 'SECRET',
        severidade: 'CRÍTICA',
        titulo: `VULNERABILIDADE CRÍTICA: Banco Firebase Aberto (.read: true)`,
        detalhe: `A base ${fb}/.json está respondendo com dados públicos abertos sem requerer autenticação. Prova de conceito direta: curl -s "${fb}/.json". Falha de impacto crítico para Bug Bounty!`,
        cwe: 'CWE-200',
      });
    } else {
      achados.push({
        id: `MOB-FB-${Date.now().toString(36)}`,
        categoria: 'SECRET',
        severidade: 'MÉDIA',
        titulo: `Banco Firebase Database Identificado`,
        detalhe: `Instância Firebase ${fb} encontrada no binário. Acesso anônimo restrito por regras de segurança.`,
        cwe: 'CWE-200',
      });
    }
  }

  if (s3Buckets.size > 0) {
    achados.push({
      id: 'MOB-S3',
      categoria: 'SECRET',
      severidade: 'ALTA',
      titulo: `${s3Buckets.size} Bucket(s) AWS S3 Detectado(s)`,
      detalhe: `Buckets de armazenamento na nuvem encontrados no app: ${Array.from(s3Buckets).slice(0, 3).join(', ')}. Testar permissão de ListBucket pública.`,
      cwe: 'CWE-200',
    });
  }

  // 7. Consolidação de SSL Pinning & Proxy Interception
  const sslPinningAudit: SslPinningAudit = {
    statusPinning: temCertificadosUsuario
      ? 'PERMITE_CERTIFICADOS_USUARIO'
      : temPinningConfigurado
      ? 'CONFIGURADO'
      : 'AUSENTE',
    detalhe: temCertificadosUsuario
      ? 'O app autoriza certificados de CA de usuário (<certificates src="user" />). Tráfego HTTPS pode ser inspecionado diretamente no Burp Suite.'
      : temPinningConfigurado
      ? 'Certificate Pinning (OkHttp CertificatePinner ou TrustKit) identificado. Utilize o script do Frida para desativar em tempo real.'
      : 'Nenhum Certificate Pinning estrito detectado. Comunicações com o backend podem ser interceptadas usando Burp Suite instalando o certificado de CA no sistema.',
    facilidadeBypass: temCertificadosUsuario
      ? 'MUITO_FACIL (Burp Direto)'
      : temPinningConfigurado
      ? 'FACIL (Script Frida Pronto)'
      : 'MUITO_FACIL (Burp Direto)',
    fridaScriptPronto: `// Universal Android SSL Pinning Bypass (IrisMobile Pro)
Java.perform(function () {
    var array_list = Java.use("java.util.ArrayList");
    var ApiClient = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    ApiClient.checkTrustedRecursive.implementation = function(a1, a2, a3, a4, a5, a6) {
        return array_list.$new();
    };
    console.log("[+] IrisMobile: SSL Pinning Bypassed com sucesso!");
});`,
    objectionComando: `objection --gadget ${packageId || '<package>'} explore --startup-command "android sslpinning disable"`,
  };

  // 8. Consolidação do Radar de Malware
  const permissoesArray = Array.from(permissoes);
  const temPermissaoAcessibilidade = permissoesArray.some((p) => p.includes('BIND_ACCESSIBILITY_SERVICE'));
  const temPermissaoOverlay = permissoesArray.some((p) => p.includes('SYSTEM_ALERT_WINDOW'));
  const temPermissaoSms = permissoesArray.some((p) => p.includes('RECEIVE_SMS') || p.includes('READ_SMS') || p.includes('SEND_SMS'));
  const temPermissaoInstall = permissoesArray.some((p) => p.includes('REQUEST_INSTALL_PACKAGES'));

  let scoreAmeaca = 0;

  const permissoesClassificadas: PermissaoClassificada[] = permissoesArray.map((perm) => {
    const config = DICIONARIO_PERMISSOES[perm];
    if (config) {
      return {
        permissao: perm,
        nivelRisco: config.nivel,
        categoria: config.categoria,
        motivo: config.motivo,
        utilizadaPorMalware: config.malware,
      };
    }
    return {
      permissao: perm,
      nivelRisco: 'NORMAL',
      categoria: 'Geral',
      motivo: 'Permissão padrão de sistema ou customizada do desenvolvedor.',
      utilizadaPorMalware: false,
    };
  });

  if (temPermissaoAcessibilidade || acessibilidadeDetectada) {
    scoreAmeaca += 35;
    indicadoresTrojan.push({
      tipo: 'ACCESSIBILITY_ABUSE',
      severidade: 'CRÍTICA',
      titulo: 'Vetor Crítico: Abuso de Acessibilidade (ATS / Keylogger)',
      evidencia: temPermissaoAcessibilidade ? 'BIND_ACCESSIBILITY_SERVICE declarada no Manifest' : 'Chamadas a AccessibilityNodeInfo / getRootInActiveWindow no DEX',
      impacto: 'Permite interceptar textos digitados pelo usuário, roubar dados de qualquer app na tela e clicar em botões bancários automaticamente.',
    });
  }

  if (temPermissaoOverlay || overlayDetectado) {
    scoreAmeaca += 25;
    indicadoresTrojan.push({
      tipo: 'OVERLAY_ATTACK',
      severidade: 'ALTA',
      titulo: 'Vetor de Ataque: Overlay de Tela (SYSTEM_ALERT_WINDOW)',
      evidencia: 'Permissão android.permission.SYSTEM_ALERT_WINDOW presente no pacote',
      impacto: 'Capacidade de desenhar formulários falsos por cima de aplicativos bancários abertos para pescar senhas e biometria.',
    });
  }

  if (temPermissaoSms) {
    scoreAmeaca += 20;
    indicadoresTrojan.push({
      tipo: 'SMS_INTERCEPTION',
      severidade: 'ALTA',
      titulo: 'Interceptação Silenciosa de SMS (Códigos 2FA/OTP)',
      evidencia: 'Permissões RECEIVE_SMS / READ_SMS requisitadas',
      impacto: 'Leitura automática de códigos de segurança de dois fatores e autenticações bancárias.',
    });
  }

  if (dynamicCodeLoadingDetectado) {
    scoreAmeaca += 25;
    indicadoresTrojan.push({
      tipo: 'DYNAMIC_CODE_LOADING',
      severidade: 'ALTA',
      titulo: 'Carregamento Dinâmico de Código (DexClassLoader / Dropper)',
      evidencia: 'Chamada explícita a DexClassLoader ou InMemoryDexClassLoader no código compilado',
      impacto: 'O aplicativo tem capacidade de baixar executáveis secundários criptografados da internet e executá-los em memória sem validação.',
    });
  }

  if (bancosAlvosDetectados.size > 0) {
    scoreAmeaca += 30;
    const bancosStr = Array.from(bancosAlvosDetectados).join(', ');
    indicadoresTrojan.push({
      tipo: 'OVERLAY_ATTACK',
      severidade: 'CRÍTICA',
      titulo: `Lista de Alvos Financeiros no Binário (${bancosAlvosDetectados.size} Bancos)`,
      evidencia: `Referências diretas a: ${bancosStr}`,
      impacto: 'O aplicativo monitora a abertura de apps de bancos específicos para acionar injeção de telas ou roubo de saldo.',
    });
  }

  if (telegramC2Detectado) {
    scoreAmeaca += 30;
    indicadoresTrojan.push({
      tipo: 'BACKGROUND_STEALTH',
      severidade: 'CRÍTICA',
      titulo: 'Canal de Exfiltração C2 via Telegram Bot Detectado',
      evidencia: 'Chamada a api.telegram.org/bot<token>/sendMessage encontrada no código',
      impacto: 'Malwares utilizam bots do Telegram como infraestrutura de Comando e Controle (C2) para exfiltrar SMS, dados bancários e credenciais.',
    });
  }

  if (tecnicasEvasao.size > 0) {
    scoreAmeaca += 10;
    indicadoresTrojan.push({
      tipo: 'ANTI_DEBUG_ROOT',
      severidade: 'MÉDIA',
      titulo: 'Mecanismos de Anti-Análise e Evasão Detectados',
      evidencia: Array.from(tecnicasEvasao).join(' | '),
      impacto: 'Tenta detectar se está sendo executado em ambiente de segurança ou depuração por analistas.',
    });
  }

  if (temPermissaoInstall && dynamicCodeLoadingDetectado) {
    scoreAmeaca += 20;
    indicadoresTrojan.push({
      tipo: 'BACKGROUND_STEALTH',
      severidade: 'CRÍTICA',
      titulo: 'Assinatura Combinada: Dropper de Pacotes Externos',
      evidencia: 'REQUEST_INSTALL_PACKAGES + Dynamic Dex Loading',
      impacto: 'Combinação clássica para instalação forçada de payloads maliciosos.',
    });
  }

  if (scoreAmeaca > 100) scoreAmeaca = 100;

  let threatLevel: 'LIMPO' | 'BAIXO' | 'SUSPEITO' | 'ALTO_RISCO_MALWARE' = 'LIMPO';
  let veredito = 'Nenhum indicador clássico de trojan bancário ou dropper foi identificado.';

  if (scoreAmeaca >= 60) {
    threatLevel = 'ALTO_RISCO_MALWARE';
    veredito = 'ALTO RISCO: O aplicativo contém múltiplas assinaturas comportamentais de Trojan Bancário, Spyware ou Dropper.';
  } else if (scoreAmeaca >= 30) {
    threatLevel = 'SUSPEITO';
    veredito = 'SUSPEITO: O aplicativo utiliza recursos privilegiados ou permissões comumente associadas a vetores de ataque.';
  } else if (scoreAmeaca > 0) {
    threatLevel = 'BAIXO';
    veredito = 'BAIXO: Indicadores pontuais de controle de ambiente (anti-root/evasão) sem assinaturas ativas de trojan.';
  }

  const malwareAnalysis: MalwareAnalysisResult = {
    isSuspicious: scoreAmeaca >= 30,
    threatLevel,
    scoreAmeaca,
    veredito,
    hashes: {
      md5,
      sha1,
      sha256,
    },
    virusTotalLink: `https://www.virustotal.com/gui/file/${sha256}`,
    malwareBazaarLink: `https://bazaar.abuse.ch/sample/${sha256}/`,
    indicadoresTrojan,
    permissoesClassificadas,
    tecnicasEvasao: Array.from(tecnicasEvasao),
  };

  // Contagem de severidades
  const criticos = achados.filter((a) => a.severidade === 'CRÍTICA').length;
  const altos = achados.filter((a) => a.severidade === 'ALTA').length;
  const medios = achados.filter((a) => a.severidade === 'MÉDIA').length;
  const baixos = achados.filter((a) => a.severidade === 'BAIXA').length;

  let scoreSeguranca = 100 - (criticos * 25 + altos * 15 + medios * 8 + baixos * 3);
  if (scoreSeguranca < 10) scoreSeguranca = 10;

  return {
    id: `mob_${Date.now()}_${Math.random().toString(36).substring(2, 7)}`,
    nomeArquivo,
    plataforma,
    tamanhoMb: Number((buffer.length / (1024 * 1024)).toFixed(2)),
    packageId,
    versao,
    timestamp: Date.now(),
    scoreSeguranca,
    hashes: {
      md5,
      sha1,
      sha256,
    },
    malwareAnalysis,
    resumo: {
      criticos,
      altos,
      medios,
      baixos,
      totalEndpoints: endpoints.size,
      totalSecrets: segredos.length,
      totalMalwareIndicators: indicadoresTrojan.length,
      totalDeepLinks: deepLinksAuditados.length,
      totalWebViewsRisco: webViewAudit.length,
    },
    achados,
    permissoes: permissoesArray,
    endpoints: Array.from(endpoints),
    segredos,
    componentesExportados: Array.from(componentesExportados),
    urlSchemes: Array.from(urlSchemes),
    firebaseBuckets: Array.from(firebaseBuckets),
    s3Buckets: Array.from(s3Buckets),
    deepLinksAuditados,
    webViewAudit,
    armazenamentoInseguro,
    sslPinningAudit,
    manifestXml: manifestXmlDecodificado,
  };
}

/**
 * Consulta e baixa metadados ou APKs da Google Play Store ou App Store dado um Package Name ou Link
 */
export async function buscarMetadadosLoja(identificador: string): Promise<{
  sucesso: boolean;
  loja?: 'Play Store' | 'App Store' | 'Download Direto';
  nomeApp?: string;
  packageId?: string;
  versao?: string;
  descricao?: string;
  downloadUrl?: string;
  downloadUrls?: string[];
  linksEspelhoNavegador?: Array<{ nome: string; url: string }>;
  erro?: string;
}> {
  let limpo = identificador.trim().replace(/^["']|["']$/g, '');

  // Atalhos amigáveis comuns
  if (['clear', 'clear app', 'clearapp', 'clearme'].includes(limpo.toLowerCase())) {
    limpo = 'com.clearme.clearapp';
  }

  // Se o usuário colou o link do HackerOne
  if (limpo.includes('hackerone.com')) {
    const programa = limpo.split('hackerone.com/')[1]?.split('/')[0]?.split('?')[0];
    if (programa?.toLowerCase() === 'clear') {
      limpo = 'com.clearme.clearapp';
    } else {
      return {
        sucesso: false,
        erro: `Você colou o link da página do HackerOne (${programa}). Para auditar o aplicativo móvel, copie o Package ID do app Android listado no escopo do programa (ex: com.clearme.clearapp) ou envie o arquivo .apk!`,
      };
    }
  }

  // 1. Link direto de arquivo .apk, .xapk ou .ipa
  if (/^https?:\/\/.*\.(apk|xapk|ipa)(\?.*)?$/i.test(limpo)) {
    return {
      sucesso: true,
      loja: 'Download Direto',
      downloadUrl: limpo,
      nomeApp: limpo.split('/').pop()?.split('?')[0],
    };
  }

  // 2. Play Store, APKPure, APKCombo ou Package ID (ex: com.clearme.clearapp, com.whatsapp)
  if (
    limpo.includes('play.google.com') ||
    limpo.includes('apkpure') ||
    limpo.includes('apkcombo') ||
    /^[a-z0-9_]+(\.[a-z0-9_]+)+$/i.test(limpo)
  ) {
    let pkg = limpo;
    if (limpo.includes('id=')) {
      pkg = limpo.split('id=')[1].split('&')[0];
    } else if (limpo.includes('apkpure.net') || limpo.includes('apkcombo.com')) {
      const match = limpo.match(/([a-z0-9_]+(\.[a-z0-9_]+)+)/i);
      if (match) pkg = match[1];
    }

    let nomeReal = pkg;
    let descricaoReal: string | undefined;

    // Busca metadados oficiais na página da Play Store
    try {
      const resPage = await axios.get(`https://play.google.com/store/apps/details?id=${pkg}&hl=pt_BR`, {
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        },
        timeout: 6000,
      });
      const html = resPage.data;
      const ogTitle = html.match(/property="og:title"\s+content="([^"]+)"/i) || html.match(/content="([^"]+)"\s+property="og:title"/i);
      if (ogTitle && ogTitle[1]) {
        nomeReal = ogTitle[1].replace(' – Apps no Google Play', '').replace(' - Apps on Google Play', '').trim();
      }
      const ogDesc = html.match(/property="og:description"\s+content="([^"]+)"/i) || html.match(/content="([^"]+)"\s+property="og:description"/i);
      if (ogDesc && ogDesc[1]) {
        descricaoReal = ogDesc[1].trim();
      }
    } catch {}

    return {
      sucesso: true,
      loja: 'Play Store',
      nomeApp: nomeReal,
      packageId: pkg,
      descricao: descricaoReal,
      downloadUrl: `https://d.apkpure.net/b/APK/${pkg}?version=latest`,
      downloadUrls: [
        `https://d.apkpure.net/b/APK/${pkg}?version=latest`,
        `https://d.apkpure.net/b/XAPK/${pkg}?version=latest`,
      ],
      linksEspelhoNavegador: [
        { nome: 'APKPure', url: `https://apkpure.com/search?q=${pkg}` },
        { nome: 'APKCombo', url: `https://apkcombo.com/pt/${pkg}/` },
        { nome: 'APKFab', url: `https://apkfab.com/search?q=${pkg}` },
        { nome: 'Google Play', url: `https://play.google.com/store/apps/details?id=${pkg}` },
      ],
    };
  }

  // 3. Apple App Store
  if (limpo.includes('apps.apple.com') || /id\d+/.test(limpo) || /^\d{8,11}$/.test(limpo)) {
    const idMatch = limpo.match(/id(\d+)/);
    const appId = idMatch ? idMatch[1] : limpo.replace(/\D/g, '');

    try {
      const res = await axios.get(`https://itunes.apple.com/lookup?id=${appId}`, { timeout: 6000 });
      if (res.data?.results && res.data.results.length > 0) {
        const item = res.data.results[0];
        return {
          sucesso: true,
          loja: 'App Store',
          nomeApp: item.trackName,
          packageId: item.bundleId,
          versao: item.version,
          descricao: item.description?.slice(0, 200),
        };
      }
    } catch {}
  }

  return {
    sucesso: false,
    erro: 'Não foi possível reconhecer o link ou identificador. Envie um Package ID (ex: com.bimiboo.mysteries) ou link .apk direto.',
  };
}
