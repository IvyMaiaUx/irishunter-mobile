export interface SubdomItem {
  subdominio: string;
  ip?: string;
  cname?: string;
  status?: number;
  titulo?: string;
  tecnologias?: string[];
  servidor?: string;
  latenciaMs?: number;
  portasAbertas?: number[];
  online?: boolean;
}

export interface EndpointItem {
  url: string;
  parametroSuspeito?: string;
  categoriaRisco?: 'IDOR' | 'SSRF / Redirect' | 'XSS' | 'LFI / Traversal' | 'Info / Debug' | 'Geral';
}

export interface SecretItem {
  tipo: string;
  valorMasc: string;
  valor?: string;
  origem: string;
  severidade: 'CRÍTICA' | 'ALTA' | 'MÉDIA';
  descricao: string;
}

export interface ArquivoCriticoItem {
  caminho: string;
  status: number;
  tamanho: number;
  vulneravel: boolean;
  detalhe?: string;
}

export interface GitleaksMatch {
  ruleID: string;
  description: string;
  secret: string;
  file: string;
  startLine: number;
  author?: string;
  date?: string;
}

export interface TakeoverFinding {
  subdominio: string;
  cname: string;
  servico: string;
  vulneravel: boolean;
  fingerprint?: string;
  detalhe: string;
}

export interface CorsFinding {
  url: string;
  originTestado: string;
  allowOrigin?: string;
  allowCredentials?: boolean;
  vulneravel: boolean;
  severidade: 'CRÍTICA' | 'MÉDIA' | 'SEGURO';
  detalhe: string;
}

export interface SecurityHeaderAudit {
  header: string;
  status: 'PROTEGIDO' | 'AUSENTE' | 'ALERTA';
  valor?: string;
  severidade: 'ALTA' | 'MÉDIA' | 'BAIXA';
  descricao: string;
  risco: string;
}

export interface DnsRecordItem {
  tipo: 'A' | 'CNAME' | 'MX' | 'TXT' | 'NS' | 'SPF' | 'DMARC';
  valor: string;
  detalhe?: string;
}

export interface JsEndpointItem {
  rota: string;
  origemJs: string;
  tipo: 'API' | 'ADMIN' | 'AUTH' | 'INTERNO' | 'ROTA';
}

export interface OriginIpFinding {
  ip: string;
  subdominioOrigem: string;
  resolvidoVia: 'DNS A Direto' | 'MX Server' | 'Subdomínio Interno' | 'Histórico SSL';
  cloudflare: boolean;
  statusHttp?: number;
  titulo?: string;
  servidor?: string;
  confianca: 'CONFIRMADO (BYPASS)' | 'PROVÁVEL ORIGEM' | 'SUSPEITO';
  curlPoc: string;
  detalhe: string;
}

export interface AssetDiff {
  alvo: string;
  temScanAnterior: boolean;
  dataScanAnterior?: string;
  novosSubdominios: string[];
  subdominiosRemovidos: string[];
  novosArquivosCriticos: string[];
  novosTakeovers: string[];
  totalNovos: number;
}

export interface PocReportItem {
  id: string;
  vulnerabilidade: string;
  alvo: string;
  severidade: 'CRÍTICA' | 'ALTA' | 'MÉDIA' | 'BAIXA';
  cvssScore: string;
  cvssVector: string;
  curlPoc: string;
  hackerOneMarkdown: string;
  bugcrowdVrt: string;
  descricao: string;
  passosReproducao: string[];
  impacto: string;
  remediacao: string;
}

export interface CloudBucketFinding {
  nome: string;
  provedor: 'AWS S3' | 'Google Cloud' | 'Azure Blob';
  url: string;
  status: 'PUBLICO_ABERTO' | 'PROTEGIDO' | 'NAO_EXISTE';
  detalhe: string;
}

export interface AveHunterFinding {
  biblioteca: string;
  versaoDetectada: string;
  cve?: string;
  severidade: 'CRÍTICA' | 'ALTA' | 'MÉDIA' | 'BAIXA' | 'INFO';
  cvss?: string;
  descricao: string;
  origemScript?: string;
}

export interface SocScore {
  pontuacao: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  cor: string;
  totalPenalidades: number;
  penalidades: Array<{ item: string; pontos: number; motivo: string }>;
}

export interface ConfigAlertas {
  telegramToken: string;
  telegramChatId: string;
  discordWebhook: string;
  notificarTakeover: boolean;
  notificarCriticos: boolean;
  notificarNovosAtivos: boolean;
}

export interface ScanResult {
  id: string;
  alvo: string;
  modoScan?: 'stealth' | 'tatico' | 'agressivo';
  timestamp: number;
  status: 'rodando' | 'concluido' | 'erro';
  progresso: number;
  etapaAtual: string;
  subdominios: SubdomItem[];
  endpoints: EndpointItem[];
  segredos: SecretItem[];
  arquivosCriticos: ArquivoCriticoItem[];
  takeovers: TakeoverFinding[];
  cors: CorsFinding[];
  headersSeguranca: SecurityHeaderAudit[];
  dnsRecords: DnsRecordItem[];
  rotasJs: JsEndpointItem[];
  originIps?: OriginIpFinding[];
  cloudBuckets?: CloudBucketFinding[];
  aveHunterFindings?: AveHunterFinding[];
  socScore?: SocScore;
  assetDiff?: AssetDiff;
  pocReports?: PocReportItem[];
  asnInfo?: {
    asn: string;
    organizacao: string;
    pais: string;
    prefixos: string[];
  };
  logs: string[];
}

export interface MobileSecurityFinding {
  id: string;
  categoria: 'CONFIG' | 'PERMISSAO' | 'SECRET' | 'NETWORK' | 'EXPORTED_COMPONENT' | 'MALWARE_INDICATOR' | 'EVASION_TECHNIQUE';
  severidade: 'CRÍTICA' | 'ALTA' | 'MÉDIA' | 'BAIXA' | 'INFO';
  titulo: string;
  detalhe: string;
  arquivo?: string;
  cwe?: string;
}

export interface MalwareIndicator {
  tipo: 'ACCESSIBILITY_ABUSE' | 'OVERLAY_ATTACK' | 'SMS_INTERCEPTION' | 'DYNAMIC_CODE_LOADING' | 'ANTI_DEBUG_ROOT' | 'BACKGROUND_STEALTH' | 'DANGEROUS_PERMISSIONS';
  severidade: 'CRÍTICA' | 'ALTA' | 'MÉDIA';
  titulo: string;
  evidencia: string;
  impacto: string;
}

export interface PermissaoClassificada {
  permissao: string;
  nivelRisco: 'CRÍTICA' | 'ALTA' | 'MÉDIA' | 'NORMAL';
  categoria: string;
  motivo: string;
  utilizadaPorMalware: boolean;
}

export interface MalwareAnalysisResult {
  isSuspicious: boolean;
  threatLevel: 'LIMPO' | 'BAIXO' | 'SUSPEITO' | 'ALTO_RISCO_MALWARE';
  scoreAmeaca: number;
  veredito: string;
  hashes: {
    md5: string;
    sha1: string;
    sha256: string;
  };
  virusTotalLink: string;
  malwareBazaarLink: string;
  indicadoresTrojan: MalwareIndicator[];
  permissoesClassificadas: PermissaoClassificada[];
  tecnicasEvasao: string[];
}

export interface DeepLinkItem {
  scheme: string;
  host?: string;
  path?: string;
  autoVerify: boolean;
  activityAlvo?: string;
  vulnerabilidade: 'SEQUESTRO_PROVAVEL' | 'CUSTOM_SCHEME_INSEGURO' | 'SEGURO';
  detalhe: string;
  comandoTesteAdb: string;
}

export interface WebViewAuditItem {
  arquivo: string;
  problema: string;
  risco: 'CRÍTICA' | 'ALTA' | 'MÉDIA';
  detalhe: string;
  cwe: string;
}

export interface InsecureStorageAuditItem {
  tipo: 'LOG_VAZAMENTO' | 'SHARED_PREFS_INSEGURO' | 'SQLITE_SEM_SQLCIPHER' | 'BIOMETRIC_LOCAL_BYPASS';
  severidade: 'ALTA' | 'MÉDIA' | 'BAIXA';
  titulo: string;
  evidencia: string;
  detalhe: string;
  arquivo: string;
}

export interface SslPinningAudit {
  statusPinning: 'AUSENTE' | 'CONFIGURADO' | 'PERMITE_CERTIFICADOS_USUARIO';
  detalhe: string;
  facilidadeBypass: 'MUITO_FACIL (Burp Direto)' | 'FACIL (Script Frida Pronto)' | 'DIFICIL (Custom Native Pinning)';
  fridaScriptPronto: string;
  objectionComando: string;
}

export interface OWASPLabItem {
  nome: string;
  categoria: string;
  descricao: string;
  vulnerabilidadesPraticadas: string[];
  linkGithub: string;
  dicaBounty: string;
}

export interface MobileAuditResult {
  id: string;
  nomeArquivo: string;
  plataforma: 'Android (APK)' | 'iOS (IPA)';
  tamanhoMb: number;
  packageId?: string;
  nomeApp?: string;
  versao?: string;
  timestamp: number;
  scoreSeguranca: number;
  hashes?: {
    md5: string;
    sha1: string;
    sha256: string;
  };
  malwareAnalysis?: MalwareAnalysisResult;
  resumo: {
    criticos: number;
    altos: number;
    medios: number;
    baixos: number;
    totalEndpoints: number;
    totalSecrets: number;
    totalMalwareIndicators?: number;
    totalDeepLinks?: number;
    totalWebViewsRisco?: number;
  };
  achados: MobileSecurityFinding[];
  permissoes: string[];
  endpoints: string[];
  segredos: SecretItem[];
  componentesExportados?: string[];
  urlSchemes?: string[];
  firebaseBuckets?: string[];
  s3Buckets?: string[];
  deepLinksAuditados?: DeepLinkItem[];
  webViewAudit?: WebViewAuditItem[];
  armazenamentoInseguro?: InsecureStorageAuditItem[];
  sslPinningAudit?: SslPinningAudit;
  manifestXml?: string;
}
