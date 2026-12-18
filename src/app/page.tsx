'use client';

import React, { useState } from 'react';
import {
  Smartphone,
  Upload,
  Globe,
  Search,
  AlertTriangle,
  RefreshCw,
  Shield,
  Key,
  Unlock,
  Cloud,
  Compass,
  Copy,
  Check,
  Download,
  Server,
  ExternalLink,
  Radio,
  Layers,
  Terminal,
  Skull,
  Lock,
  Link2,
  Code2,
  Database,
  Network,
  BookOpen,
  Fingerprint,
  Eye,
  EyeOff,
  Play,
  X,
  Camera,
} from 'lucide-react';
import { MobileAuditResult } from '@/lib/types';

export default function MobileDashboard() {
  const [mobileResultado, setMobileResultado] = useState<MobileAuditResult | null>(null);
  const [mobileAnalisando, setMobileAnalisando] = useState(false);
  const [mobileInputStore, setMobileInputStore] = useState('');
  const [mobileErro, setMobileErro] = useState<string | null>(null);
  const [infoAppLoja, setInfoAppLoja] = useState<any | null>(null);
  const [mobileTabInterna, setMobileTabInterna] = useState<
    'achados' | 'deeplinks' | 'webviews' | 'storage' | 'ssl' | 'malware' | 'componentes' | 'secrets' | 'endpoints' | 'cloud' | 'labs' | 'manifest'
  >('achados');
  const [mobileFiltroEndpoints, setMobileFiltroEndpoints] = useState('');
  const [filtroManifest, setFiltroManifest] = useState('DeeplinkResolverActivity');
  const [copiado, setCopiado] = useState(false);
  const [hashCopiado, setHashCopiado] = useState<string | null>(null);
  const [adbCopiado, setAdbCopiado] = useState<string | null>(null);
  const [fridaCopiado, setFridaCopiado] = useState(false);
  const [segredosRevelados, setSegredosRevelados] = useState<Record<number, boolean>>({});
  const [segredoCopiadoIdx, setSegredoCopiadoIdx] = useState<number | null>(null);
  const [adbModalOpen, setAdbModalOpen] = useState(false);
  const [adbExecutando, setAdbExecutando] = useState(false);
  const [adbResultado, setAdbResultado] = useState<any | null>(null);

  // Auto-restauração do localStorage ao abrir ou recarregar
  React.useEffect(() => {
    try {
      const salvo = typeof window !== 'undefined' ? localStorage.getItem('irishunter_last_mobile_audit') : null;
      if (salvo) {
        setMobileResultado(JSON.parse(salvo));
      }
    } catch {}
  }, []);

  const salvarResultado = (data: MobileAuditResult) => {
    setMobileResultado(data);
    try {
      if (typeof window !== 'undefined') {
        localStorage.setItem('irishunter_last_mobile_audit', JSON.stringify(data));
      }
    } catch {}
  };

  const limparAuditoria = () => {
    setMobileResultado(null);
    try {
      if (typeof window !== 'undefined') {
        localStorage.removeItem('irishunter_last_mobile_audit');
      }
    } catch {}
  };

  const carregarApkLocal = async () => {
    setMobileAnalisando(true);
    setMobileErro(null);
    try {
      const res = await fetch('/api/mobile-analyze');
      const data = await res.json();
      if (!res.ok || data.error) {
        throw new Error(data.error || 'Erro ao carregar APK local');
      }
      salvarResultado(data);
      if (data.malwareAnalysis?.threatLevel === 'ALTO_RISCO_MALWARE') {
        setMobileTabInterna('malware');
      } else if (data.achados && data.achados.length > 0) {
        setMobileTabInterna('achados');
      }
    } catch (err: any) {
      setMobileErro(err.message);
    } finally {
      setMobileAnalisando(false);
    }
  };

  const executarTesteAdb = async (comando?: string, scheme?: string, component?: string) => {
    setAdbModalOpen(true);
    setAdbExecutando(true);
    setAdbResultado(null);
    try {
      const res = await fetch('/api/adb-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          comando,
          scheme,
          component,
          packageId: mobileResultado?.packageId,
        }),
      });
      const data = await res.json();
      setAdbResultado(data);
    } catch (err: any) {
      setAdbResultado({
        sucesso: false,
        dispositivoConectado: false,
        erro: err.message || 'Falha ao conectar com o serviço ADB local.',
      });
    } finally {
      setAdbExecutando(false);
    }
  };

  const executarUploadMobile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setMobileAnalisando(true);
    setMobileErro(null);
    setInfoAppLoja(null);
    try {
      const formData = new FormData();
      formData.append('file', file);
      const res = await fetch('/api/mobile-analyze', {
        method: 'POST',
        body: formData,
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        throw new Error(data.error || 'Erro ao processar pacote');
      }
      salvarResultado(data);
      if (data.malwareAnalysis?.threatLevel === 'ALTO_RISCO_MALWARE') {
        setMobileTabInterna('malware');
      } else if (data.achados && data.achados.length > 0) {
        setMobileTabInterna('achados');
      } else {
        setMobileTabInterna('endpoints');
      }
    } catch (err: any) {
      setMobileErro(err.message || 'Falha na auditoria do arquivo.');
    } finally {
      setMobileAnalisando(false);
    }
  };

  const executarAnaliseStore = async () => {
    if (!mobileInputStore.trim()) return;
    setMobileAnalisando(true);
    setMobileErro(null);
    setInfoAppLoja(null);
    try {
      const res = await fetch('/api/mobile-analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identificador: mobileInputStore.trim() }),
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        throw new Error(data.error || 'Falha ao buscar app');
      }
      if (data.metadadosApenas) {
        setInfoAppLoja(data.info);
      } else {
        salvarResultado(data);
        if (data.malwareAnalysis?.threatLevel === 'ALTO_RISCO_MALWARE') {
          setMobileTabInterna('malware');
        } else if (data.achados && data.achados.length > 0) {
          setMobileTabInterna('achados');
        } else {
          setMobileTabInterna('endpoints');
        }
      }
    } catch (err: any) {
      setMobileErro(err.message || 'Falha ao analisar identificador da loja.');
    } finally {
      setMobileAnalisando(false);
    }
  };

  const baixarEndpointsTxt = () => {
    if (!mobileResultado || mobileResultado.endpoints.length === 0) return;
    const txt = mobileResultado.endpoints.join('\n');
    const blob = new Blob([txt], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `endpoints_${mobileResultado.packageId || 'mobile'}.txt`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const copiarRelatorioH1 = () => {
    if (!mobileResultado) return;
    const relatorio = `## Relatório de Auditoria Mobile - IrisMobile Pro

**Alvo:** ${mobileResultado.nomeApp || mobileResultado.nomeArquivo}  
**Plataforma:** ${mobileResultado.plataforma}  
**Package / Bundle ID:** \`${mobileResultado.packageId || 'N/A'}\`  
**Security Score:** ${mobileResultado.scoreSeguranca}/100  
**Threat Level:** ${mobileResultado.malwareAnalysis?.threatLevel || 'N/A'} (Score de Ameaça: ${mobileResultado.malwareAnalysis?.scoreAmeaca || 0}/100)  
**SHA-256:** \`${mobileResultado.hashes?.sha256 || 'N/A'}\`  

---

### Resumo de Achados & Bug Bounty
* **Críticos:** ${mobileResultado.resumo.criticos}
* **Altos:** ${mobileResultado.resumo.altos}
* **Médios:** ${mobileResultado.resumo.medios}
* **Deep Links Auditados:** ${mobileResultado.deepLinksAuditados?.length || 0}
* **WebViews de Risco:** ${mobileResultado.webViewAudit?.length || 0}
* **Endpoints Encontrados:** ${mobileResultado.endpoints.length}
* **Secrets Detectados:** ${mobileResultado.segredos.length}

---

### Vulnerabilidades & Achados de Segurança
${mobileResultado.achados.map((a, i) => `${i + 1}. **[${a.severidade}] ${a.titulo}** (${a.cwe || 'N/A'})\n   * Detalhe: ${a.detalhe}\n   * Arquivo de Origem: \`${a.arquivo || 'N/A'}\``).join('\n\n')}

---

### Endpoints Internos Relevantes
\`\`\`
${mobileResultado.endpoints.slice(0, 20).join('\n')}
\`\`\`

*Gerado por IrisMobile Pro - Android Bug Bounty & Mobile Security Suite*`;

    navigator.clipboard.writeText(relatorio);
    setCopiado(true);
    setTimeout(() => setCopiado(false), 2000);
  };

  const copiarHash = (tipo: string, valor: string) => {
    navigator.clipboard.writeText(valor);
    setHashCopiado(tipo);
    setTimeout(() => setHashCopiado(null), 2000);
  };

  const copiarTextoGenerico = (texto: string, callback: () => void) => {
    navigator.clipboard.writeText(texto);
    callback();
  };

  return (
    <div className="min-h-screen bg-[#06070f] text-[#e8edf5] flex flex-col font-sans">
      {/* ══ HEADER BAR ════════════════════════════════════════════════════════════ */}
      <header className="border-b border-[#00e5ff]/15 bg-[#080a14]/95 backdrop-blur-md sticky top-0 z-50 px-4 md:px-8 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="relative flex items-center justify-center w-9 h-9 md:w-11 md:h-11 rounded-xl bg-gradient-to-br from-[#00e5ff]/20 to-[#7209b7]/30 border border-[#00e5ff]/30 shadow-[0_0_15px_rgba(0,229,255,0.25)] flex-shrink-0">
            <Smartphone className="w-5 h-5 text-[#00e5ff] animate-pulse" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-orbitron text-lg md:text-xl font-black tracking-widest bg-gradient-to-r from-[#00e5ff] via-[#7209b7] to-[#ff006e] bg-clip-text text-transparent">
                IRISMOBILE
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-[#00e5ff]/10 text-[#00e5ff] border border-[#00e5ff]/30 font-bold tracking-wider">
                PRO
              </span>
            </div>
            <p className="hidden sm:block text-[10px] font-mono text-zinc-400 tracking-wider">
              ANDROID BUG BOUNTY & MALWARE RADAR
            </p>
          </div>
        </div>

        {/* Hub de Download Direto quando a loja bloqueia download automatizado */}
        {infoAppLoja && (
          <div className="p-5 rounded-xl bg-gradient-to-r from-blue-950/40 via-zinc-900 to-indigo-950/40 border border-blue-500/40 space-y-3 animate-fadeIn">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="w-10 h-10 rounded-lg bg-[#00e5ff]/10 border border-[#00e5ff]/30 flex items-center justify-center">
                  <Smartphone className="w-5 h-5 text-[#00e5ff]" />
                </div>
                <div>
                  <h4 className="font-orbitron text-sm font-bold text-white">
                    {infoAppLoja.nomeApp || infoAppLoja.packageId}
                  </h4>
                  <span className="text-xs font-mono text-zinc-400">Package ID: {infoAppLoja.packageId}</span>
                </div>
              </div>
              <span className="text-[10px] font-mono px-2.5 py-1 rounded-md bg-blue-500/20 text-blue-300 border border-blue-500/40 font-bold">
                APP ENCONTRADO NA LOJA
              </span>
            </div>

            {infoAppLoja.descricao && (
              <p className="text-xs text-zinc-300 font-sans leading-relaxed">
                {infoAppLoja.descricao}
              </p>
            )}

            <div className="p-3.5 bg-black/60 rounded-lg border border-zinc-800 space-y-2.5">
              <p className="text-xs text-zinc-300 font-sans">
                A Google Play protege downloads de servidores sem sessão de dispositivo. Clique em um dos espelhos abaixo para baixar o arquivo <strong>.APK</strong> no seu navegador (leva 2 segundos) e depois arraste para a caixa de upload ao lado:
              </p>
              <div className="flex flex-wrap gap-2 pt-1">
                {(infoAppLoja.linksEspelhoNavegador || [
                  { nome: 'APKPure', url: `https://apkpure.com/search?q=${infoAppLoja.packageId}` },
                  { nome: 'APKCombo', url: `https://apkcombo.com/pt/${infoAppLoja.packageId}/` },
                  { nome: 'APKFab', url: `https://apkfab.com/search?q=${infoAppLoja.packageId}` },
                ]).map((link: any, idx: number) => (
                  <a
                    key={idx}
                    href={link.url}
                    target="_blank"
                    rel="noreferrer"
                    className="px-3 py-1.5 rounded-lg bg-[#00e5ff]/10 hover:bg-[#00e5ff]/20 text-[#00e5ff] border border-[#00e5ff]/30 text-xs font-mono font-bold flex items-center gap-1.5 transition-all"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Baixar via {link.nome}</span>
                  </a>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Quick Tabs & Status */}
        <div className="flex items-center gap-3">
          <button
            onClick={() => setMobileTabInterna('labs')}
            className={`px-3 py-1.5 rounded-lg border text-xs font-mono flex items-center gap-1.5 transition-all cursor-pointer ${
              mobileTabInterna === 'labs'
                ? 'bg-[#7209b7]/30 border-[#7209b7] text-white font-bold'
                : 'border-zinc-700 bg-zinc-900/60 text-zinc-300 hover:text-white hover:border-[#00e5ff]/40'
            }`}
          >
            <BookOpen className="w-3.5 h-3.5 text-[#00e5ff]" />
            <span className="hidden sm:inline">Guia Bug Bounty & Labs OWASP</span>
            <span className="sm:hidden">Labs</span>
          </button>

          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#00e5ff]/5 border border-[#00e5ff]/20">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#00ff88] opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-[#00ff88]"></span>
            </span>
            <span className="text-[11px] font-mono text-zinc-300">
              RADAR: <span className="text-[#00ff88] font-bold">ONLINE</span>
            </span>
          </div>
        </div>
      </header>

      {/* ══ MAIN BODY ════════════════════════════════════════════════════════════ */}
      <main className="flex-1 max-w-6xl w-full mx-auto p-4 md:p-8 space-y-6">
        {/* Painel de Entrada: Upload ou Link da Loja / APK */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Opção 1: Upload Direto (APK, XAPK ou IPA) */}
          <div className="cyber-card p-6 border-dashed border-[#00e5ff]/30 hover:border-[#00e5ff]/60 transition-all flex flex-col items-center justify-center text-center relative group">
            <input
              type="file"
              accept=".apk,.xapk,.ipa"
              onChange={executarUploadMobile}
              disabled={mobileAnalisando}
              className="absolute inset-0 w-full h-full opacity-0 cursor-pointer z-10 disabled:cursor-not-allowed"
            />
            <div className="w-14 h-14 rounded-2xl bg-[#00e5ff]/10 border border-[#00e5ff]/30 flex items-center justify-center mb-3 group-hover:scale-110 transition-transform">
              <Upload className="w-7 h-7 text-[#00e5ff]" />
            </div>
            <h4 className="font-orbitron text-sm font-bold text-white mb-1">
              UPLOAD DE PACOTE (.APK OU .IPA)
            </h4>
            <p className="text-xs text-zinc-400 font-mono max-w-xs mb-3">
              Arraste e solte o APK para auditar Deep Links, WebViews, Biometria, Secrets e Malware.
            </p>
            <span className="text-[10px] font-mono px-3 py-1 rounded bg-zinc-800 text-zinc-400 border border-zinc-700">
              Formatos: .apk · .xapk · .ipa (iOS)
            </span>
          </div>

          {/* Opção 2: Link da Loja, Link Direto .APK ou Package ID */}
          <div className="cyber-card p-6 flex flex-col justify-between">
            <div>
              <div className="flex items-center gap-2 mb-2">
                <Globe className="w-4 h-4 text-[#7209b7]" />
                <h4 className="font-orbitron text-sm font-bold text-white">
                  ANALISAR POR LINK OU PACKAGE ID
                </h4>
              </div>
              <p className="text-xs text-zinc-400 font-sans mb-3">
                Cole o link da Play Store, link direto de download .apk ou o Package ID:
              </p>
              <input
                type="text"
                value={mobileInputStore}
                onChange={(e) => setMobileInputStore(e.target.value)}
                placeholder="Ex: com.reddit.frontpage, link da Play Store ou URL direta .apk..."
                disabled={mobileAnalisando}
                className="w-full px-3.5 py-2.5 text-xs font-mono bg-black/60 border border-zinc-700 rounded-lg text-white placeholder-zinc-500 focus:outline-none focus:border-[#00e5ff]"
              />
            </div>

            <button
              onClick={executarAnaliseStore}
              disabled={mobileAnalisando || !mobileInputStore.trim()}
              className="mt-4 w-full py-2.5 px-4 rounded-lg bg-gradient-to-r from-[#00e5ff]/20 to-[#7209b7]/30 border border-[#00e5ff]/40 text-[#00e5ff] font-orbitron text-xs font-bold hover:bg-[#00e5ff]/30 transition-all cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed flex items-center justify-center gap-2"
            >
              <Search className="w-4 h-4" />
              <span>{mobileAnalisando ? 'BAIXANDO & AUDITANDO TUDO...' : 'ANALISAR TUDO AUTOMATICAMENTE'}</span>
            </button>
          </div>
        </div>

        {/* Banner de Carga Rápida do APK Baixado no Computador */}
        <div className="p-4 rounded-xl bg-gradient-to-r from-emerald-950/40 via-zinc-900 to-cyan-950/40 border border-emerald-500/40 flex flex-col md:flex-row items-center justify-between gap-3 shadow-lg">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center">
              <Smartphone className="w-5 h-5 text-emerald-400" />
            </div>
            <div>
              <h5 className="font-orbitron text-xs font-bold text-white flex items-center gap-2">
                PACOTE DO BANCO PLATA EXTRAÍDO NO DISCO
                <span className="text-[9px] font-mono px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">
                  dif.tech.plata.apk (100.17 MB)
                </span>
              </h5>
              <p className="text-xs text-zinc-400 font-sans">
                O arquivo oficial já está salvo na máquina. Clique para abrir os 156 endpoints, Deep Links e testes ADB.
              </p>
            </div>
          </div>
          <button
            onClick={carregarApkLocal}
            disabled={mobileAnalisando}
            className="w-full md:w-auto px-5 py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-black font-orbitron text-xs font-bold transition-all cursor-pointer flex items-center justify-center gap-2 flex-shrink-0 disabled:opacity-50"
          >
            <Play className="w-4 h-4 fill-black text-black" />
            <span>{mobileAnalisando ? 'AUDITANDO ARQUIVO...' : 'CARREGAR AUDITORIA COMPLETA'}</span>
          </button>
        </div>

        {/* Hub de Download Direto quando a loja bloqueia download automatizado */}
        {infoAppLoja && (
          <div className="p-5 rounded-xl bg-gradient-to-r from-blue-950/40 via-zinc-900 to-indigo-950/40 border border-blue-500/40 space-y-3 animate-fadeIn">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="w-10 h-10 rounded-lg bg-[#00e5ff]/10 border border-[#00e5ff]/30 flex items-center justify-center">
                  <Smartphone className="w-5 h-5 text-[#00e5ff]" />
                </div>
                <div>
                  <h4 className="font-orbitron text-sm font-bold text-white">
                    {infoAppLoja.nomeApp || infoAppLoja.packageId}
                  </h4>
                  <span className="text-xs font-mono text-zinc-400">Package ID: {infoAppLoja.packageId}</span>
                </div>
              </div>
              <span className="text-[10px] font-mono px-2.5 py-1 rounded-md bg-blue-500/20 text-blue-300 border border-blue-500/40 font-bold">
                APP ENCONTRADO NA LOJA
              </span>
            </div>

            {infoAppLoja.descricao && (
              <p className="text-xs text-zinc-300 font-sans leading-relaxed">
                {infoAppLoja.descricao}
              </p>
            )}

            <div className="p-3.5 bg-black/60 rounded-lg border border-zinc-800 space-y-2.5">
              <p className="text-xs text-zinc-300 font-sans">
                A Google Play protege downloads de servidores sem sessão de dispositivo. Clique em um dos espelhos abaixo para baixar o arquivo <strong>.APK</strong> no seu navegador (leva 2 segundos) e depois arraste para a caixa de upload ao lado:
              </p>
              <div className="flex flex-wrap gap-2 pt-1">
                {(infoAppLoja.linksEspelhoNavegador || [
                  { nome: 'APKPure', url: `https://apkpure.com/search?q=${infoAppLoja.packageId}` },
                  { nome: 'APKCombo', url: `https://apkcombo.com/pt/${infoAppLoja.packageId}/` },
                  { nome: 'APKFab', url: `https://apkfab.com/search?q=${infoAppLoja.packageId}` },
                ]).map((link: any, idx: number) => (
                  <a
                    key={idx}
                    href={link.url}
                    target="_blank"
                    rel="noreferrer"
                    className="px-3 py-1.5 rounded-lg bg-[#00e5ff]/10 hover:bg-[#00e5ff]/20 text-[#00e5ff] border border-[#00e5ff]/30 text-xs font-mono font-bold flex items-center gap-1.5 transition-all"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Baixar via {link.nome}</span>
                  </a>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Alerta de Erro ou Notificação */}
        {mobileErro && (
          <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-start gap-3 animate-fadeIn">
            <AlertTriangle className="w-5 h-5 text-amber-400 flex-shrink-0 mt-0.5" />
            <div className="text-xs text-amber-200 font-sans">
              <p>{mobileErro}</p>
            </div>
          </div>
        )}

        {/* Spinner de Carregamento */}
        {mobileAnalisando && (
          <div className="p-10 cyber-card text-center space-y-3 animate-pulse">
            <div className="inline-block p-4 rounded-full bg-[#00e5ff]/10 border border-[#00e5ff]/30">
              <RefreshCw className="w-7 h-7 text-[#00e5ff] animate-spin" />
            </div>
            <h4 className="font-orbitron text-base font-bold text-white">AUDITANDO 100% DO APLICATIVO MOBILE...</h4>
            <p className="text-xs font-mono text-zinc-400">
              Escaneando todos os DEX, auditando Deep Link Hijacking, WebViews, bypass de Biometria, SSL Pinning e testando base Firebase ativa.
            </p>
          </div>
        )}

        {/* ══ ABA PERMANENTE: GUIA BUG BOUNTY & OWASP LABS ══ */}
        {mobileTabInterna === 'labs' && (
          <div className="space-y-6 animate-fadeIn">
            <div className="p-5 rounded-xl bg-gradient-to-r from-[#7209b7]/20 via-zinc-900 to-[#00e5ff]/10 border border-[#7209b7]/40 space-y-2">
              <h3 className="font-orbitron text-base font-bold text-white flex items-center gap-2">
                <BookOpen className="w-5 h-5 text-[#00e5ff]" />
                GUIA PRÁTICO DE ANDROID BUG BOUNTY & LABORATÓRIOS OWASP
              </h3>
              <p className="text-xs text-zinc-300 font-sans leading-relaxed">
                O Bug Bounty em aplicativos Android consiste em testar a segurança de APKs e de suas APIs de backend para encontrar falhas antes que sejam exploradas por criminosos. Aqui estão os laboratórios oficiais para você treinar sem risco legal e as ferramentas essenciais.
              </p>
            </div>

            {/* Ferramentas Essenciais */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <div className="cyber-card p-4 space-y-1 border-[#00e5ff]/20">
                <h5 className="font-orbitron text-xs font-bold text-[#00e5ff]">1. INTERCEPTAÇÃO</h5>
                <p className="text-xs font-bold text-white">Burp Suite / Caido</p>
                <p className="text-[11px] text-zinc-400">Proxy HTTP/HTTPS para interceptar tráfego e alterar parâmetros em tempo de voo.</p>
              </div>
              <div className="cyber-card p-4 space-y-1 border-[#7209b7]/20">
                <h5 className="font-orbitron text-xs font-bold text-[#a742f5]">2. ENGENHARIA REVERSA</h5>
                <p className="text-xs font-bold text-white">Jadx-GUI & APKTool</p>
                <p className="text-[11px] text-zinc-400">Descompilação dos arquivos DEX para código Java limpo e legível.</p>
              </div>
              <div className="cyber-card p-4 space-y-1 border-[#ff006e]/20">
                <h5 className="font-orbitron text-xs font-bold text-[#ff006e]">3. INSTRUMENTAÇÃO DINÂMICA</h5>
                <p className="text-xs font-bold text-white">Frida & Objection</p>
                <p className="text-[11px] text-zinc-400">Bypass de SSL Pinning, Root Check e alteração de variáveis em tempo real.</p>
              </div>
              <div className="cyber-card p-4 space-y-1 border-emerald-500/20">
                <h5 className="font-orbitron text-xs font-bold text-emerald-400">4. AUTOMAÇÃO E COLETA</h5>
                <p className="text-xs font-bold text-white">IrisMobile & ADB</p>
                <p className="text-[11px] text-zinc-400">Varredura de segredos, teste de componentes exportados e deep links.</p>
              </div>
            </div>

            {/* Apps Vulneráveis para Treinar */}
            <div className="space-y-3">
              <h4 className="font-orbitron text-sm font-bold text-white">LABORATÓRIOS E APPS VULNERÁVEIS PARA PRATICAR:</h4>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {[
                  {
                    nome: 'OVAA (OWASP Vulnerable Android App)',
                    desc: 'Laboratório criado pela Oversecured focado em Deep Link Hijacking, Armazenamento Inseguro de Tokens, Insecure Logging e vazamentos de dados.',
                    falhas: ['Deep Link Hijacking', 'Armazenamento Inseguro', 'Insecure PendingIntent'],
                    link: 'https://github.com/oversecured/ovaa',
                  },
                  {
                    nome: 'Damn Vulnerable Bank',
                    desc: 'Aplicativo bancário vulnerável criado para ensinar bypass de biometria, bypass de Root Detection, Insecure Intent Extras e manipulação de transações.',
                    falhas: ['Bypass de Biometria', 'Bypass de Root', 'Intent Redirection'],
                    link: 'https://github.com/rewanthcool/Damn-Vulnerable-Bank',
                  },
                  {
                    nome: 'InsecureShop',
                    desc: 'App de e-commerce propositalmente vulnerável focado em exploração de WebViews, Insecure Broadcast Receivers e autorização quebrada.',
                    falhas: ['WebViews Exploitation', 'Intent Redirection', 'Insecure Broadcast'],
                    link: 'https://github.com/optiv/insecure-shop',
                  },
                  {
                    nome: 'InjuredAndroid',
                    desc: 'Desafios CTF de Android: flags escondidas, Firebase com leitura pública sem senha, extração de SQLite desprotegido e XSS local.',
                    falhas: ['Firebase Aberto (.json)', 'Bancos SQLite Planos', 'XSS em WebView'],
                    link: 'https://github.com/B3nac/InjuredAndroid',
                  },
                ].map((lab, i) => (
                  <div key={i} className="cyber-card p-4 flex flex-col justify-between space-y-3">
                    <div>
                      <div className="flex items-center justify-between mb-1">
                        <h5 className="font-orbitron text-xs font-bold text-white">{lab.nome}</h5>
                        <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#00e5ff]/10 text-[#00e5ff] border border-[#00e5ff]/30">
                          TREINO
                        </span>
                      </div>
                      <p className="text-xs text-zinc-300 font-sans mb-3">{lab.desc}</p>
                      <div className="flex flex-wrap gap-1.5">
                        {lab.falhas.map((f, j) => (
                          <span key={j} className="text-[10px] font-mono px-2 py-0.5 rounded bg-zinc-800 text-zinc-300">
                            {f}
                          </span>
                        ))}
                      </div>
                    </div>
                    <a
                      href={lab.link}
                      target="_blank"
                      rel="noreferrer"
                      className="px-3 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-xs font-mono text-zinc-200 hover:text-white flex items-center justify-center gap-1.5 transition-all"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                      <span>Ver Repositório Oficial no GitHub</span>
                    </a>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* ══ RELATÓRIO DO SCAN REAL ══ */}
        {mobileResultado && mobileTabInterna !== 'labs' && (
          <div className="space-y-6 animate-fadeIn">
            {/* Banner de Dados do App & Threat Status */}
            <div className="p-5 rounded-xl bg-gradient-to-r from-[#00e5ff]/10 via-zinc-900 to-[#7209b7]/15 border border-[#00e5ff]/30 flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <div className="w-12 h-12 rounded-xl bg-[#00e5ff]/20 border border-[#00e5ff]/40 flex items-center justify-center font-orbitron font-black text-base text-[#00e5ff]">
                  {mobileResultado.plataforma.includes('iOS') ? 'iOS' : 'APK'}
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="font-orbitron text-base font-bold text-white">
                      {mobileResultado.nomeApp || mobileResultado.nomeArquivo}
                    </h3>
                    {mobileResultado.malwareAnalysis?.threatLevel === 'ALTO_RISCO_MALWARE' && (
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-red-600/30 text-red-400 border border-red-500 font-bold flex items-center gap-1">
                        <Skull className="w-3 h-3" />
                        MALWARE DETECTADO
                      </span>
                    )}
                  </div>
                  <p className="text-xs font-mono text-zinc-400">
                    {mobileResultado.packageId ? `ID: ${mobileResultado.packageId}` : mobileResultado.nomeArquivo} · {mobileResultado.tamanhoMb} MB
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-4">
                {mobileResultado.malwareAnalysis && (
                  <div className="text-right border-r border-zinc-800 pr-4">
                    <span className="text-[10px] font-mono text-zinc-400 uppercase block">Threat Level</span>
                    <span className={`font-orbitron text-sm font-black ${
                      mobileResultado.malwareAnalysis.threatLevel === 'ALTO_RISCO_MALWARE'
                        ? 'text-red-400'
                        : mobileResultado.malwareAnalysis.threatLevel === 'SUSPEITO'
                        ? 'text-orange-400'
                        : 'text-[#00ff88]'
                    }`}>
                      {mobileResultado.malwareAnalysis.threatLevel} ({mobileResultado.malwareAnalysis.scoreAmeaca}%)
                    </span>
                  </div>
                )}

                <div className="text-right">
                  <span className="text-[10px] font-mono text-zinc-400 uppercase block">Security Score</span>
                  <span className={`font-orbitron text-xl font-black ${
                    mobileResultado.scoreSeguranca >= 80 ? 'text-[#00ff88]' : mobileResultado.scoreSeguranca >= 50 ? 'text-amber-400' : 'text-[#ff0055]'
                  }`}>
                    {mobileResultado.scoreSeguranca} / 100
                  </span>
                </div>

                <button
                  onClick={copiarRelatorioH1}
                  className="px-3 py-2 rounded-lg border border-[#00e5ff]/40 bg-[#00e5ff]/10 hover:bg-[#00e5ff]/20 text-[#00e5ff] text-xs font-mono font-bold flex items-center gap-1.5 transition-all cursor-pointer"
                  title="Copiar Relatório Formatado para HackerOne"
                >
                  {copiado ? <Check className="w-4 h-4 text-[#00ff88]" /> : <Copy className="w-4 h-4" />}
                  <span>{copiado ? 'COPIADO!' : 'RELATÓRIO H1'}</span>
                </button>
              </div>
            </div>

            {/* Hashes Criptográficos */}
            {mobileResultado.hashes && (
              <div className="p-3 rounded-lg bg-black/60 border border-zinc-800 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
                <div className="flex flex-wrap items-center gap-4">
                  <div className="flex items-center gap-1.5">
                    <span className="text-zinc-500 font-bold">SHA-256:</span>
                    <code className="text-zinc-300 max-w-xs md:max-w-md truncate" title={mobileResultado.hashes.sha256}>
                      {mobileResultado.hashes.sha256}
                    </code>
                    <button
                      onClick={() => copiarHash('sha256', mobileResultado.hashes!.sha256)}
                      className="text-zinc-500 hover:text-white"
                      title="Copiar SHA-256"
                    >
                      {hashCopiado === 'sha256' ? <Check className="w-3 h-3 text-[#00ff88]" /> : <Copy className="w-3 h-3" />}
                    </button>
                  </div>

                  <div className="flex items-center gap-1.5">
                    <span className="text-zinc-500 font-bold">MD5:</span>
                    <code className="text-zinc-300">{mobileResultado.hashes.md5}</code>
                    <button
                      onClick={() => copiarHash('md5', mobileResultado.hashes!.md5)}
                      className="text-zinc-500 hover:text-white"
                      title="Copiar MD5"
                    >
                      {hashCopiado === 'md5' ? <Check className="w-3 h-3 text-[#00ff88]" /> : <Copy className="w-3 h-3" />}
                    </button>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <a
                    href={`https://www.virustotal.com/gui/file/${mobileResultado.hashes.sha256}`}
                    target="_blank"
                    rel="noreferrer"
                    className="px-2.5 py-1 rounded bg-blue-500/10 text-blue-400 hover:bg-blue-500/20 border border-blue-500/30 flex items-center gap-1 text-[11px] transition-all"
                  >
                    <ExternalLink className="w-3 h-3" />
                    <span>VirusTotal</span>
                  </a>
                  <a
                    href={`https://bazaar.abuse.ch/sample/${mobileResultado.hashes.sha256}/`}
                    target="_blank"
                    rel="noreferrer"
                    className="px-2.5 py-1 rounded bg-purple-500/10 text-purple-400 hover:bg-purple-500/20 border border-purple-500/30 flex items-center gap-1 text-[11px] transition-all"
                  >
                    <ExternalLink className="w-3 h-3" />
                    <span>MalwareBazaar</span>
                  </a>
                </div>
              </div>
            )}

            {/* Grid de Resumo de Vulnerabilidades */}
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3">
              <div className="cyber-card p-3 text-center border-red-500/20 bg-red-500/5">
                <span className="text-[10px] font-mono text-zinc-400 uppercase block">Críticos</span>
                <span className="font-orbitron text-xl font-bold text-red-400">{mobileResultado.resumo.criticos}</span>
              </div>
              <div className="cyber-card p-3 text-center border-orange-500/20 bg-orange-500/5">
                <span className="text-[10px] font-mono text-zinc-400 uppercase block">Altos</span>
                <span className="font-orbitron text-xl font-bold text-orange-400">{mobileResultado.resumo.altos}</span>
              </div>
              <div className="cyber-card p-3 text-center border-[#00e5ff]/20 bg-[#00e5ff]/5">
                <span className="text-[10px] font-mono text-zinc-400 uppercase block">Deep Links</span>
                <span className="font-orbitron text-xl font-bold text-[#00e5ff]">
                  {mobileResultado.deepLinksAuditados?.length || 0}
                </span>
              </div>
              <div className="cyber-card p-3 text-center border-yellow-500/20 bg-yellow-500/5">
                <span className="text-[10px] font-mono text-zinc-400 uppercase block">WebViews</span>
                <span className="font-orbitron text-xl font-bold text-yellow-400">
                  {mobileResultado.webViewAudit?.length || 0}
                </span>
              </div>
              <div className="cyber-card p-3 text-center border-[#ff006e]/20 bg-[#ff006e]/5">
                <span className="text-[10px] font-mono text-zinc-400 uppercase block">Secrets</span>
                <span className="font-orbitron text-xl font-bold text-[#ff006e]">{mobileResultado.segredos.length}</span>
              </div>
              <div className="cyber-card p-3 text-center border-purple-500/20 bg-purple-500/5">
                <span className="text-[10px] font-mono text-zinc-400 uppercase block">Malware Vetores</span>
                <span className="font-orbitron text-xl font-bold text-purple-400">
                  {mobileResultado.malwareAnalysis?.indicadoresTrojan.length || 0}
                </span>
              </div>
            </div>

            {/* Sub-Abas do Mobile Hunter */}
            <div className="flex gap-2 border-b border-zinc-800 pb-2 overflow-x-auto">
              {[
                { id: 'achados', label: `Bugs & Achados (${mobileResultado.achados.length})`, icon: Shield },
                { id: 'deeplinks', label: `Deep Link Hijacking (${mobileResultado.deepLinksAuditados?.length || 0})`, icon: Link2 },
                { id: 'webviews', label: `WebViews & XSS (${mobileResultado.webViewAudit?.length || 0})`, icon: Code2 },
                { id: 'storage', label: `Armazenamento & Biometria (${mobileResultado.armazenamentoInseguro?.length || 0})`, icon: Database },
                { id: 'ssl', label: `SSL Pinning & Proxy (${mobileResultado.sslPinningAudit?.statusPinning || 'N/A'})`, icon: Network },
                {
                  id: 'malware',
                  label: `Radar Malware (${mobileResultado.malwareAnalysis?.indicadoresTrojan.length || 0})`,
                  icon: Skull,
                  destaque: mobileResultado.malwareAnalysis?.threatLevel === 'ALTO_RISCO_MALWARE',
                },
                { id: 'componentes', label: `IPC & Componentes (${mobileResultado.componentesExportados?.length || 0})`, icon: Layers },
                { id: 'secrets', label: `Secrets (${mobileResultado.segredos.length})`, icon: Key },
                { id: 'endpoints', label: `Endpoints (${mobileResultado.endpoints.length})`, icon: Globe },
                { id: 'cloud', label: `Firebase & S3 (${(mobileResultado.firebaseBuckets?.length || 0) + (mobileResultado.s3Buckets?.length || 0)})`, icon: Cloud },
                { id: 'manifest', label: 'Manifest XML', icon: Terminal },
              ].map((subTab) => {
                const SubIcon = subTab.icon;
                const ativa = mobileTabInterna === subTab.id;
                return (
                  <button
                    key={subTab.id}
                    onClick={() => setMobileTabInterna(subTab.id as any)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-mono transition-all cursor-pointer flex items-center gap-1.5 flex-shrink-0 ${
                      ativa
                        ? 'bg-[#00e5ff]/20 text-[#00e5ff] border border-[#00e5ff]/40 font-bold'
                        : subTab.destaque
                        ? 'text-red-400 bg-red-500/10 border border-red-500/30'
                        : 'text-zinc-400 hover:text-white bg-zinc-900/60'
                    }`}
                  >
                    <SubIcon className="w-3.5 h-3.5" />
                    <span>{subTab.label}</span>
                  </button>
                );
              })}
            </div>

            {/* ══ 1. BUGS & ACHADOS GERAIS ══ */}
            {mobileTabInterna === 'achados' && (
              <div className="space-y-3">
                {mobileResultado.achados.length === 0 ? (
                  <div className="p-8 cyber-card text-center text-zinc-500 font-mono text-xs">
                    Nenhuma vulnerabilidade estática severa detectada no pacote.
                  </div>
                ) : (
                  mobileResultado.achados.map((item, idx) => (
                    <div
                      key={idx}
                      className={`p-4 rounded-xl border flex flex-col md:flex-row md:items-center justify-between gap-3 ${
                        item.severidade === 'CRÍTICA'
                          ? 'bg-red-500/10 border-red-500/30'
                          : item.severidade === 'ALTA'
                          ? 'bg-orange-500/10 border-orange-500/30'
                          : item.severidade === 'MÉDIA'
                          ? 'bg-yellow-500/10 border-yellow-500/30'
                          : 'bg-zinc-900 border-zinc-800'
                      }`}
                    >
                      <div>
                        <div className="flex items-center gap-2 mb-1">
                          <span
                            className={`text-[9px] font-mono px-2 py-0.5 rounded font-bold uppercase ${
                              item.severidade === 'CRÍTICA'
                                ? 'bg-red-500 text-black'
                                : item.severidade === 'ALTA'
                                ? 'bg-orange-500 text-black'
                                : item.severidade === 'MÉDIA'
                                ? 'bg-yellow-500 text-black'
                                : 'bg-zinc-800 text-zinc-300'
                            }`}
                          >
                            {item.severidade}
                          </span>
                          <h5 className="font-orbitron text-xs font-bold text-white">{item.titulo}</h5>
                          {item.cwe && <span className="text-[10px] font-mono text-zinc-400">({item.cwe})</span>}
                        </div>
                        <p className="text-xs text-zinc-300 font-sans">{item.detalhe}</p>
                        {item.arquivo && (
                          <span className="text-[10px] font-mono text-zinc-500 mt-1 block">
                            Origem: {item.arquivo}
                          </span>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {/* ══ 2. DEEP LINK HIJACKING (BUG BOUNTY VETOR Nº 1) ══ */}
            {mobileTabInterna === 'deeplinks' && (
              <div className="space-y-4">
                <div className="p-4 cyber-card space-y-1">
                  <h5 className="font-orbitron text-xs font-bold text-white flex items-center gap-2">
                    <Link2 className="w-4 h-4 text-[#00e5ff]" />
                    SEQUESTRO DE DEEP LINKS (INTENT FILTER HIJACKING)
                  </h5>
                  <p className="text-xs text-zinc-400 font-sans">
                    Se o aplicativo intercepta esquemas HTTP/HTTPS sem <code className="text-[#00e5ff]">android:autoVerify="true"</code>, ou usa schemes customizados para autenticação OAuth (<code className="text-[#00e5ff]">myapp://login?token=...</code>), um aplicativo malicioso pode registrar o mesmo esquema e roubar a sessão do usuário.
                  </p>
                </div>

                {(!mobileResultado.deepLinksAuditados || mobileResultado.deepLinksAuditados.length === 0) ? (
                  <div className="p-8 cyber-card text-center text-zinc-500 font-mono text-xs">
                    Nenhum Deep Link ou Custom Scheme registrado no AndroidManifest.xml.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {mobileResultado.deepLinksAuditados.map((dl, idx) => (
                      <div key={idx} className="p-4 cyber-card space-y-2 border-l-4 border-l-[#00e5ff]">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className={`text-[9px] font-mono px-2 py-0.5 rounded font-bold uppercase ${
                              dl.vulnerabilidade === 'SEQUESTRO_PROVAVEL'
                                ? 'bg-orange-500 text-black'
                                : 'bg-[#00e5ff]/20 text-[#00e5ff] border border-[#00e5ff]/40'
                            }`}>
                              {dl.vulnerabilidade}
                            </span>
                            <code className="text-xs font-mono font-bold text-white">
                              {dl.scheme}://{dl.host || ''}
                            </code>
                          </div>
                          <span className="text-[10px] font-mono text-zinc-400">
                            autoVerify: {dl.autoVerify ? 'TRUE (SEGURO)' : 'FALSE (VULNERÁVEL)'}
                          </span>
                        </div>

                        <p className="text-xs text-zinc-300 font-sans">{dl.detalhe}</p>

                        <div className="p-2 bg-black/60 rounded border border-zinc-800 flex items-center justify-between gap-2">
                          <code className="text-[11px] font-mono text-zinc-300 truncate">{dl.comandoTesteAdb}</code>
                          <button
                            onClick={() => copiarTextoGenerico(dl.comandoTesteAdb, () => setAdbCopiado(`dl_${idx}`))}
                            className="px-2.5 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-[10px] font-mono flex items-center gap-1 cursor-pointer flex-shrink-0"
                          >
                            {adbCopiado === `dl_${idx}` ? <Check className="w-3 h-3 text-[#00ff88]" /> : <Terminal className="w-3 h-3" />}
                            <span>{adbCopiado === `dl_${idx}` ? 'COPIADO!' : 'COPIAR ADB'}</span>
                          </button>
                          <button
                            onClick={() => executarTesteAdb(dl.comandoTesteAdb, dl.scheme, dl.activityAlvo)}
                            className="px-2.5 py-1 rounded bg-[#00e5ff]/20 hover:bg-[#00e5ff]/30 text-[#00e5ff] text-[10px] font-mono flex items-center gap-1 cursor-pointer flex-shrink-0 border border-[#00e5ff]/30 transition-all"
                            title="Disparar Intent no aparelho físico via ADB e capturar tela"
                          >
                            <Play className="w-3 h-3 text-[#00e5ff]" />
                            <span>EXECUTAR NO APARELHO</span>
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* ══ 3. WEBVIEWS & XSS ══ */}
            {mobileTabInterna === 'webviews' && (
              <div className="space-y-4">
                <div className="p-4 cyber-card space-y-1">
                  <h5 className="font-orbitron text-xs font-bold text-white flex items-center gap-2">
                    <Code2 className="w-4 h-4 text-yellow-400" />
                    AUDITORIA DE WEBVIEWS & INTENT REDIRECTION
                  </h5>
                  <p className="text-xs text-zinc-400 font-sans">
                    Configurações perigosas em WebViews permitem que páginas maliciosas acessem o sandbox privado do app (<code className="text-[#00e5ff]">file:///data/data/</code>) ou executem código nativo no celular via <code className="text-[#00e5ff]">addJavascriptInterface</code>.
                  </p>
                </div>

                {(!mobileResultado.webViewAudit || mobileResultado.webViewAudit.length === 0) ? (
                  <div className="p-8 cyber-card text-center text-zinc-500 font-mono text-xs">
                    Nenhuma WebView com flags de risco detectada no código compilado.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {mobileResultado.webViewAudit.map((wv, idx) => (
                      <div key={idx} className="p-4 cyber-card space-y-1 border-l-4 border-l-yellow-400">
                        <div className="flex items-center gap-2">
                          <span className={`text-[9px] font-mono px-2 py-0.5 rounded font-bold uppercase ${
                            wv.risco === 'ALTA' ? 'bg-orange-500 text-black' : 'bg-yellow-500 text-black'
                          }`}>
                            {wv.risco}
                          </span>
                          <h6 className="font-orbitron text-xs font-bold text-white">{wv.problema}</h6>
                          <span className="text-[10px] font-mono text-zinc-400">({wv.cwe})</span>
                        </div>
                        <p className="text-xs text-zinc-300 font-sans">{wv.detalhe}</p>
                        <span className="text-[10px] font-mono text-zinc-500 block">Arquivo: {wv.arquivo}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* ══ 4. ARMAZENAMENTO INSEGURO & BIOMETRIA ══ */}
            {mobileTabInterna === 'storage' && (
              <div className="space-y-4">
                <div className="p-4 cyber-card space-y-1">
                  <h5 className="font-orbitron text-xs font-bold text-white flex items-center gap-2">
                    <Database className="w-4 h-4 text-emerald-400" />
                    ARMAZENAMENTO INSEGURO & BYPASS DE BIOMETRIA
                  </h5>
                  <p className="text-xs text-zinc-400 font-sans">
                    Análise de credenciais salvas em texto plano, SharedPreferences com permissões abertas para outros apps e validação biométrica frágil sem validação criptográfica (CryptoObject).
                  </p>
                </div>

                {(!mobileResultado.armazenamentoInseguro || mobileResultado.armazenamentoInseguro.length === 0) ? (
                  <div className="p-8 cyber-card text-center text-zinc-500 font-mono text-xs">
                    Nenhum vazamento evidente de SharedPreferences, Logcat ou Biometria detectado.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {mobileResultado.armazenamentoInseguro.map((st, idx) => (
                      <div key={idx} className="p-4 cyber-card space-y-2 border-l-4 border-l-emerald-400">
                        <div className="flex items-center gap-2">
                          <span className={`text-[9px] font-mono px-2 py-0.5 rounded font-bold uppercase ${
                            st.severidade === 'ALTA' ? 'bg-orange-500 text-black' : 'bg-yellow-500 text-black'
                          }`}>
                            {st.severidade}
                          </span>
                          <h6 className="font-orbitron text-xs font-bold text-white">{st.titulo}</h6>
                        </div>
                        <p className="text-xs text-zinc-300 font-sans">{st.detalhe}</p>
                        <div className="text-[11px] font-mono bg-black/50 p-2 rounded text-zinc-400">
                          <strong className="text-white">Evidência: </strong>{st.evidencia}
                        </div>
                        <span className="text-[10px] font-mono text-zinc-500 block">Arquivo: {st.arquivo}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* ══ 5. SSL PINNING & PROXY INTERCEPTION ══ */}
            {mobileTabInterna === 'ssl' && (
              <div className="space-y-4">
                <div className="p-4 cyber-card space-y-2 border-l-4 border-l-[#00e5ff]">
                  <div className="flex items-center justify-between">
                    <h5 className="font-orbitron text-xs font-bold text-white flex items-center gap-2">
                      <Network className="w-4 h-4 text-[#00e5ff]" />
                      STATUS DE SSL PINNING & INTERCEPTAÇÃO BURP SUITE
                    </h5>
                    <span className="text-xs font-mono px-2.5 py-0.5 rounded bg-[#00e5ff]/10 text-[#00e5ff] border border-[#00e5ff]/30 font-bold">
                      {mobileResultado.sslPinningAudit?.facilidadeBypass}
                    </span>
                  </div>
                  <p className="text-xs text-zinc-300 font-sans leading-relaxed">
                    {mobileResultado.sslPinningAudit?.detalhe}
                  </p>
                </div>

                {/* Script Frida Pronto de 1-Clique */}
                <div className="cyber-card p-4 space-y-2">
                  <div className="flex items-center justify-between">
                    <h5 className="font-orbitron text-xs font-bold text-white flex items-center gap-2">
                      <Terminal className="w-4 h-4 text-[#00ff88]" />
                      SCRIPT FRIDA PRONTO PARA BYPASS DE SSL PINNING
                    </h5>
                    <button
                      onClick={() =>
                        copiarTextoGenerico(mobileResultado.sslPinningAudit?.fridaScriptPronto || '', () => {
                          setFridaCopiado(true);
                          setTimeout(() => setFridaCopiado(false), 2000);
                        })
                      }
                      className="px-2.5 py-1 rounded bg-[#00ff88]/10 text-[#00ff88] border border-[#00ff88]/30 hover:bg-[#00ff88]/20 text-xs font-mono flex items-center gap-1 cursor-pointer"
                    >
                      {fridaCopiado ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{fridaCopiado ? 'SCRIPT COPIADO!' : 'COPIAR SCRIPT FRIDA'}</span>
                    </button>
                  </div>
                  <pre className="p-3 bg-black/80 rounded border border-zinc-800 text-[11px] font-mono text-[#00ff88] overflow-x-auto max-h-48">
                    {mobileResultado.sslPinningAudit?.fridaScriptPronto}
                  </pre>
                </div>

                {/* Comando Objection */}
                <div className="cyber-card p-4 space-y-2">
                  <h5 className="font-orbitron text-xs font-bold text-white flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-[#ff006e]" />
                    COMANDO OBJECTION DE 1 LINHA
                  </h5>
                  <div className="p-2.5 bg-black/60 rounded border border-zinc-800 flex items-center justify-between gap-2">
                    <code className="text-xs font-mono text-zinc-300 truncate">
                      {mobileResultado.sslPinningAudit?.objectionComando}
                    </code>
                    <button
                      onClick={() =>
                        copiarTextoGenerico(mobileResultado.sslPinningAudit?.objectionComando || '', () => {
                          setAdbCopiado('objection');
                          setTimeout(() => setAdbCopiado(null), 2000);
                        })
                      }
                      className="px-2.5 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-xs font-mono flex items-center gap-1 cursor-pointer flex-shrink-0"
                    >
                      {adbCopiado === 'objection' ? <Check className="w-3 h-3 text-[#00ff88]" /> : <Copy className="w-3 h-3" />}
                      <span>{adbCopiado === 'objection' ? 'COPIADO!' : 'COPIAR'}</span>
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* ══ 6. RADAR DE MALWARE ══ */}
            {mobileTabInterna === 'malware' && (
              <div className="space-y-4">
                {mobileResultado.malwareAnalysis && (
                  <div className={`p-5 rounded-xl border ${
                    mobileResultado.malwareAnalysis.threatLevel === 'ALTO_RISCO_MALWARE'
                      ? 'bg-red-950/40 border-red-500/40'
                      : mobileResultado.malwareAnalysis.threatLevel === 'SUSPEITO'
                      ? 'bg-orange-950/40 border-orange-500/40'
                      : 'bg-emerald-950/30 border-emerald-500/30'
                  }`}>
                    <div className="flex items-start gap-3">
                      <Skull className={`w-6 h-6 flex-shrink-0 mt-0.5 ${
                        mobileResultado.malwareAnalysis.threatLevel === 'ALTO_RISCO_MALWARE'
                          ? 'text-red-400 animate-pulse'
                          : mobileResultado.malwareAnalysis.threatLevel === 'SUSPEITO'
                          ? 'text-orange-400'
                          : 'text-[#00ff88]'
                      }`} />
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <h4 className="font-orbitron text-sm font-bold text-white">
                            VEREDITO DO RADAR: {mobileResultado.malwareAnalysis.threatLevel}
                          </h4>
                          <span className="text-xs font-mono px-2 py-0.5 rounded bg-black/50 text-zinc-300 border border-zinc-700">
                            Score de Ameaça: {mobileResultado.malwareAnalysis.scoreAmeaca}/100
                          </span>
                        </div>
                        <p className="text-xs text-zinc-300 font-sans leading-relaxed">
                          {mobileResultado.malwareAnalysis.veredito}
                        </p>
                      </div>
                    </div>
                  </div>
                )}

                <div className="space-y-3">
                  <h5 className="font-orbitron text-xs font-bold text-white flex items-center gap-2">
                    <Radio className="w-4 h-4 text-[#ff0055]" />
                    ASSINATURAS E VETORES DE ATAQUE IDENTIFICADOS
                  </h5>

                  {(!mobileResultado.malwareAnalysis?.indicadoresTrojan || mobileResultado.malwareAnalysis.indicadoresTrojan.length === 0) ? (
                    <div className="p-8 cyber-card text-center text-zinc-500 font-mono text-xs">
                      Nenhum vetor ativo de Trojan Bancário, Dropper ou Spyware detectado.
                    </div>
                  ) : (
                    mobileResultado.malwareAnalysis.indicadoresTrojan.map((ind, idx) => (
                      <div key={idx} className="p-4 cyber-card border-l-4 border-l-red-500 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="text-[9px] font-mono px-2 py-0.5 rounded bg-red-500 text-black font-bold uppercase">
                              {ind.severidade}
                            </span>
                            <h6 className="font-orbitron text-xs font-bold text-white">{ind.titulo}</h6>
                          </div>
                          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-zinc-800 text-zinc-400">
                            {ind.tipo}
                          </span>
                        </div>

                        <div className="text-xs font-mono bg-black/50 p-2.5 rounded border border-zinc-800 text-zinc-300">
                          <span className="text-[#00e5ff] font-bold">Evidência: </span>
                          {ind.evidencia}
                        </div>

                        <p className="text-xs text-zinc-400 font-sans">
                          <strong className="text-amber-400 font-bold">Impacto no Usuário: </strong>
                          {ind.impacto}
                        </p>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            {/* ══ 7. COMPONENTES EXPORTADOS (IPC) ══ */}
            {mobileTabInterna === 'componentes' && (
              <div className="space-y-4">
                <div className="p-4 cyber-card space-y-1">
                  <h5 className="font-orbitron text-xs font-bold text-white flex items-center gap-2">
                    <Layers className="w-4 h-4 text-amber-400" />
                    SUPERFÍCIE DE ATAQUE IPC (COMPONENTES EXPORTADOS)
                  </h5>
                  <p className="text-xs text-zinc-400 font-sans">
                    Activities, Broadcast Receivers e Services declarados com <code className="text-[#00e5ff]">exported="true"</code> sem permissão de proteção. Podem ser iniciados por qualquer app espião para burlar telas de login.
                  </p>
                </div>

                {(!mobileResultado.componentesExportados || mobileResultado.componentesExportados.length === 0) ? (
                  <div className="p-8 cyber-card text-center text-zinc-500 font-mono text-xs">
                    Nenhum componente exportado inseguro encontrado.
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {mobileResultado.componentesExportados.map((comp, idx) => (
                      <div key={idx} className="p-3 cyber-card flex flex-col md:flex-row md:items-center justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <span className="text-[9px] font-mono px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30 font-bold">
                              EXPORTED
                            </span>
                            <code className="text-xs font-mono text-white font-bold">{comp}</code>
                          </div>
                          <p className="text-[11px] text-zinc-400 font-mono">
                            Comando ADB: <span className="text-zinc-500">adb shell am start -n {mobileResultado.packageId || 'pkg'}/{comp}</span>
                          </p>
                        </div>

                        <button
                          onClick={() => {
                            const cmd = `adb shell am start -n ${mobileResultado.packageId || '<package>'}/${comp}`;
                            copiarTextoGenerico(cmd, () => {
                              setAdbCopiado(comp);
                              setTimeout(() => setAdbCopiado(null), 2000);
                            });
                          }}
                          className="px-3 py-1.5 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-xs font-mono flex items-center gap-1.5 cursor-pointer transition-all flex-shrink-0"
                        >
                          {adbCopiado === comp ? <Check className="w-3.5 h-3.5 text-[#00ff88]" /> : <Terminal className="w-3.5 h-3.5" />}
                          <span>{adbCopiado === comp ? 'COPIADO!' : 'COPIAR ADB'}</span>
                        </button>
                        <button
                          onClick={() => {
                            const cleanComp = comp.replace(/^(ACTIVITY|ACTIVITY-ALIAS|SERVICE|RECEIVER|PROVIDER):\s*/, '').trim();
                            const cmd = `adb shell am start -n ${mobileResultado.packageId || '<package>'}/${cleanComp}`;
                            executarTesteAdb(cmd, undefined, cleanComp);
                          }}
                          className="px-3 py-1.5 rounded bg-[#00e5ff]/20 hover:bg-[#00e5ff]/30 text-[#00e5ff] text-xs font-mono flex items-center gap-1.5 cursor-pointer transition-all flex-shrink-0 border border-[#00e5ff]/30"
                          title="Disparar esta Activity no aparelho via ADB"
                        >
                          <Play className="w-3.5 h-3.5 text-[#00e5ff]" />
                          <span>TESTAR NO APARELHO</span>
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* ══ 8. SECRETS & CHAVES ══ */}
            {mobileTabInterna === 'secrets' && (
              <div className="space-y-3">
                {mobileResultado.segredos.length === 0 ? (
                  <div className="p-8 cyber-card text-center text-zinc-500 font-mono text-xs">
                    Nenhum segredo ou chave privada exposta detectada.
                  </div>
                ) : (
                  mobileResultado.segredos.map((sec, idx) => (
                    <div key={idx} className="p-3 cyber-card flex items-center justify-between gap-3">
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-[9px] font-mono px-2 py-0.5 rounded bg-red-500/20 text-red-400 font-bold border border-red-500/30">
                            {sec.tipo}
                          </span>
                          <code className="text-xs font-mono text-[#00ff88] break-all">
                            {segredosRevelados[idx] && sec.valor ? sec.valor : sec.valorMasc}
                          </code>
                        </div>
                        <p className="text-[11px] text-zinc-400 font-sans mt-1">{sec.descricao}</p>
                        <span className="text-[10px] font-mono text-zinc-500">Arquivo: {sec.origem}</span>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {sec.valor && (
                          <button
                            onClick={() =>
                              setSegredosRevelados((prev) => ({ ...prev, [idx]: !prev[idx] }))
                            }
                            title={segredosRevelados[idx] ? 'Ocultar' : 'Revelar'}
                            className="p-1.5 rounded-lg border border-zinc-700 bg-black/40 hover:bg-zinc-800 text-zinc-400 hover:text-white transition-colors"
                          >
                            {segredosRevelados[idx] ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                          </button>
                        )}
                        <button
                          onClick={() => {
                            const val = sec.valor || sec.valorMasc;
                            navigator.clipboard.writeText(val);
                            setSegredoCopiadoIdx(idx);
                            setTimeout(() => setSegredoCopiadoIdx(null), 2000);
                          }}
                          title="Copiar Token / Segredo"
                          className="p-1.5 rounded-lg border border-zinc-700 bg-black/40 hover:bg-zinc-800 text-zinc-400 hover:text-emerald-400 transition-colors flex items-center gap-1 text-[11px]"
                        >
                          {segredoCopiadoIdx === idx ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {/* ══ 9. ENDPOINTS & APIS ══ */}
            {mobileTabInterna === 'endpoints' && (
              <div className="space-y-3">
                <div className="flex flex-col sm:flex-row items-center justify-between gap-3">
                  <input
                    type="text"
                    value={mobileFiltroEndpoints}
                    onChange={(e) => setMobileFiltroEndpoints(e.target.value)}
                    placeholder="Filtrar endpoints e APIs..."
                    className="px-3 py-1.5 text-xs font-mono bg-black/60 border border-zinc-700 rounded-lg text-white placeholder-zinc-500 focus:outline-none focus:border-[#00e5ff] w-full max-w-sm"
                  />
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono text-zinc-400">
                      Total: {mobileResultado.endpoints.length}
                    </span>
                    <button
                      onClick={baixarEndpointsTxt}
                      className="px-2.5 py-1 rounded bg-[#00e5ff]/10 text-[#00e5ff] border border-[#00e5ff]/30 text-xs font-mono hover:bg-[#00e5ff]/20 flex items-center gap-1 cursor-pointer"
                    >
                      <Download className="w-3 h-3" />
                      <span>Baixar .TXT</span>
                    </button>
                  </div>
                </div>

                <div className="space-y-2 max-h-96 overflow-y-auto pr-2">
                  {mobileResultado.endpoints
                    .filter((u) => u.toLowerCase().includes(mobileFiltroEndpoints.toLowerCase()))
                    .map((ep, idx) => (
                      <div key={idx} className="p-2.5 cyber-card flex items-center justify-between gap-3 hover:border-[#00e5ff]/40 transition-colors">
                        <code className="text-xs font-mono text-zinc-300 truncate max-w-xl" title={ep}>
                          {ep}
                        </code>
                        <a
                          href={ep}
                          target="_blank"
                          rel="noreferrer"
                          className="text-[10px] font-mono px-2 py-1 rounded bg-zinc-800 text-zinc-300 hover:text-white border border-zinc-700 flex items-center gap-1 flex-shrink-0"
                        >
                          <ExternalLink className="w-3 h-3" />
                          <span>Abrir</span>
                        </a>
                      </div>
                    ))}
                </div>
              </div>
            )}

            {/* ══ 10. CLOUD BUCKETS (FIREBASE & S3) ══ */}
            {mobileTabInterna === 'cloud' && (
              <div className="space-y-4">
                <div className="cyber-card p-4">
                  <h5 className="font-orbitron text-xs font-bold text-amber-400 mb-2 flex items-center gap-2">
                    <Cloud className="w-4 h-4 text-amber-400" />
                    BANCOS FIREBASE TESTADOS ({mobileResultado.firebaseBuckets?.length || 0})
                  </h5>
                  {(!mobileResultado.firebaseBuckets || mobileResultado.firebaseBuckets.length === 0) ? (
                    <p className="text-xs font-mono text-zinc-500">Nenhum banco Firebase identificado.</p>
                  ) : (
                    <div className="space-y-2">
                      {mobileResultado.firebaseBuckets.map((fb, idx) => (
                        <div key={idx} className="p-2.5 bg-black/40 rounded border border-amber-500/20 flex items-center justify-between">
                          <code className="text-xs font-mono text-amber-300">{fb}</code>
                          <a
                            href={`${fb}/.json`}
                            target="_blank"
                            rel="noreferrer"
                            className="text-[10px] font-mono px-2 py-1 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30 hover:bg-amber-500/20 flex items-center gap-1"
                          >
                            <ExternalLink className="w-3 h-3" />
                            <span>Testar /.json</span>
                          </a>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="cyber-card p-4">
                  <h5 className="font-orbitron text-xs font-bold text-[#00e5ff] mb-2 flex items-center gap-2">
                    <Server className="w-4 h-4 text-[#00e5ff]" />
                    BUCKETS AWS S3 DETECTADOS ({mobileResultado.s3Buckets?.length || 0})
                  </h5>
                  {(!mobileResultado.s3Buckets || mobileResultado.s3Buckets.length === 0) ? (
                    <p className="text-xs font-mono text-zinc-500">Nenhum bucket S3 detectado no binário.</p>
                  ) : (
                    <div className="space-y-2">
                      {mobileResultado.s3Buckets.map((s3, idx) => (
                        <div key={idx} className="p-2.5 bg-black/40 rounded border border-[#00e5ff]/20 flex items-center justify-between">
                          <code className="text-xs font-mono text-[#00e5ff]">{s3}</code>
                          <a
                            href={s3.startsWith('http') ? s3 : `https://${s3.replace('s3://', '')}.s3.amazonaws.com`}
                            target="_blank"
                            rel="noreferrer"
                            className="text-[10px] font-mono px-2 py-1 rounded bg-[#00e5ff]/10 text-[#00e5ff] border border-[#00e5ff]/30 hover:bg-[#00e5ff]/20 flex items-center gap-1"
                          >
                            <ExternalLink className="w-3 h-3" />
                            <span>Ver Bucket</span>
                          </a>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* ══ 11. MANIFEST XML AUDIT ══ */}
            {mobileTabInterna === 'manifest' && (
              <div className="space-y-4">
                <div className="flex flex-col sm:flex-row items-center justify-between gap-3 cyber-card p-3">
                  <div className="flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-[#00e5ff]" />
                    <span className="font-orbitron text-xs font-bold text-white">
                      ANDROIDMANIFEST.XML DECODIFICADO
                    </span>
                  </div>
                  <div className="flex items-center gap-2 w-full sm:w-auto">
                    <input
                      type="text"
                      value={filtroManifest}
                      onChange={(e) => setFiltroManifest(e.target.value)}
                      placeholder="Filtrar tag ou Activity..."
                      className="px-3 py-1.5 text-xs font-mono bg-black/60 border border-zinc-700 rounded-lg text-white w-full sm:w-72 focus:outline-none focus:border-[#00e5ff]"
                    />
                    <button
                      onClick={() => {
                        if (mobileResultado.manifestXml) {
                          navigator.clipboard.writeText(mobileResultado.manifestXml);
                        }
                      }}
                      className="px-3 py-1.5 rounded-lg border border-zinc-700 text-xs font-mono text-zinc-300 hover:text-white bg-zinc-800 shrink-0 cursor-pointer"
                    >
                      Copiar Tudo
                    </button>
                  </div>
                </div>

                <div className="cyber-card p-4 bg-black/80 font-mono text-xs text-zinc-300 max-h-[550px] overflow-auto whitespace-pre leading-relaxed border-zinc-800">
                  {mobileResultado.manifestXml
                    ? filtroManifest
                      ? mobileResultado.manifestXml
                          .split('\n')
                          .filter((linha, idx, arr) => {
                            const lower = filtroManifest.toLowerCase();
                            for (let i = Math.max(0, idx - 15); i < Math.min(arr.length, idx + 15); i++) {
                              if (arr[i].toLowerCase().includes(lower)) return true;
                            }
                            return false;
                          })
                          .join('\n')
                      : mobileResultado.manifestXml
                    : 'Manifest XML não disponível para este pacote.'}
                </div>
              </div>
            )}
          </div>
        )}
      </main>
    
      {/* ══ MODAL DE VALIDAÇÃO ADB & OWASP MASTG ══ */}
      {adbModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-fade-in">
          <div className="cyber-card w-full max-w-3xl max-h-[90vh] overflow-y-auto border border-[#00e5ff]/40 p-6 space-y-5 bg-[#0a0f18] text-white shadow-2xl">
            {/* Header */}
            <div className="flex items-center justify-between border-b border-zinc-800 pb-3">
              <div className="flex items-center gap-3">
                <div className="w-9 h-9 rounded-lg bg-[#00e5ff]/20 flex items-center justify-center border border-[#00e5ff]/50">
                  <Smartphone className="w-5 h-5 text-[#00e5ff]" />
                </div>
                <div>
                  <h4 className="font-orbitron text-sm font-bold text-white flex items-center gap-2">
                    VALIDAÇÃO ATIVA VIA ADB & GUIDED POC
                    {adbExecutando ? (
                      <span className="text-[10px] font-mono text-yellow-400 bg-yellow-500/20 px-2 py-0.5 rounded border border-yellow-500/30">
                        EXECUTANDO NO APARELHO...
                      </span>
                    ) : adbResultado?.dispositivoConectado ? (
                      <span className="text-[10px] font-mono text-[#00ff88] bg-[#00ff88]/20 px-2 py-0.5 rounded border border-[#00ff88]/30">
                        {adbResultado.dispositivoNome || 'APARELHO CONECTADO'}
                      </span>
                    ) : (
                      <span className="text-[10px] font-mono text-red-400 bg-red-500/20 px-2 py-0.5 rounded border border-red-500/30">
                        SEM DISPOSITIVO USB
                      </span>
                    )}
                  </h4>
                  <p className="text-xs text-zinc-400 font-sans">
                    Executa o intent no hardware em tempo real, monitora o ciclo de vida e instrui a análise.
                  </p>
                </div>
              </div>
              <button
                onClick={() => setAdbModalOpen(false)}
                className="p-1.5 rounded hover:bg-zinc-800 text-zinc-400 hover:text-white cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Body */}
            {adbExecutando ? (
              <div className="py-12 text-center space-y-3">
                <RefreshCw className="w-8 h-8 text-[#00e5ff] animate-spin mx-auto" />
                <p className="font-mono text-xs text-zinc-300">Enviando Intent via ADB para o celular...</p>
                <p className="font-sans text-[11px] text-zinc-500">Capturando resposta do sistema operacional e frame de tela.</p>
              </div>
            ) : adbResultado ? (
              <div className="space-y-4">
                {/* Alerta de Erro se houver */}
                {adbResultado.erro && (
                  <div className="p-3 bg-red-950/40 border border-red-500/40 rounded text-red-300 text-xs font-sans flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
                    <div>
                      <p className="font-bold">Aviso de Execução ADB:</p>
                      <p>{adbResultado.erro}</p>
                    </div>
                  </div>
                )}

                {/* Terminal & Saída Real */}
                <div className="space-y-1.5">
                  <span className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider">Comando & Resposta do Sistema:</span>
                  <div className="p-3 bg-black/90 rounded border border-zinc-800 font-mono text-[11px] space-y-1">
                    <p className="text-[#00e5ff]">$ {adbResultado.comandoExecutado}</p>
                    {adbResultado.saidaTerminal && (
                      <pre className="text-zinc-300 whitespace-pre-wrap">{adbResultado.saidaTerminal}</pre>
                    )}
                  </div>
                </div>

                {/* Screenshot se capturado */}
                {adbResultado.screenshotBase64 && (
                  <div className="space-y-1.5">
                    <span className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider flex items-center gap-1.5">
                      <Camera className="w-3.5 h-3.5 text-[#00ff88]" />
                      Captura de Tela em Tempo Real do Dispositivo:
                    </span>
                    <div className="p-2 bg-black/60 rounded border border-zinc-800 max-w-[280px] mx-auto">
                      <img
                        src={adbResultado.screenshotBase64}
                        alt="Screenshot do Aparelho"
                        className="rounded border border-zinc-800 w-full object-contain"
                      />
                    </div>
                  </div>
                )}

                {/* Card Educativo (Ensino / Guia) */}
                {adbResultado.guiaEducativo && (
                  <div className="p-4 bg-zinc-900/60 rounded border border-zinc-800 space-y-3 font-sans">
                    <div className="flex items-center justify-between border-b border-zinc-800 pb-2">
                      <span className="text-xs font-bold text-[#00e5ff] font-orbitron">
                        GUIA TÉCNICO OWASP MASTG
                      </span>
                      <span className="text-[10px] font-mono text-zinc-400">
                        {adbResultado.guiaEducativo.referenciaOwasp}
                      </span>
                    </div>

                    <div className="space-y-1">
                      <h6 className="text-[11px] font-bold text-white uppercase tracking-wider font-mono">1. O Que Aconteceu:</h6>
                      <p className="text-xs text-zinc-300 leading-relaxed">{adbResultado.guiaEducativo.oQueAconteceu}</p>
                    </div>

                    <div className="space-y-1">
                      <h6 className="text-[11px] font-bold text-amber-300 uppercase tracking-wider font-mono">2. Critério de Impacto Real (Bug Bounty):</h6>
                      <p className="text-xs text-zinc-300 leading-relaxed">{adbResultado.guiaEducativo.criterioVulnerabilidade}</p>
                    </div>

                    <div className="space-y-1">
                      <h6 className="text-[11px] font-bold text-emerald-400 uppercase tracking-wider font-mono">3. Passos Manuais de Validação:</h6>
                      <ul className="text-xs text-zinc-300 space-y-1 list-disc list-inside">
                        {adbResultado.guiaEducativo.passosManuais.map((passo: string, pIdx: number) => (
                          <li key={pIdx}><code className="text-[11px] font-mono text-zinc-200">{passo}</code></li>
                        ))}
                      </ul>
                    </div>

                    <div className="space-y-1 pt-1 border-t border-zinc-800/80">
                      <h6 className="text-[11px] font-bold text-blue-400 uppercase tracking-wider font-mono">4. Recomendação de Correção:</h6>
                      <p className="text-xs text-zinc-400 leading-relaxed">{adbResultado.guiaEducativo.recomendacaoCorrecao}</p>
                    </div>
                  </div>
                )}
              </div>
            ) : null}

            <div className="flex justify-end pt-2">
              <button
                onClick={() => setAdbModalOpen(false)}
                className="px-4 py-2 rounded bg-zinc-800 hover:bg-zinc-700 text-xs font-mono text-white cursor-pointer"
              >
                FECHAR
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
