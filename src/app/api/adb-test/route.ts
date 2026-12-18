import { NextRequest, NextResponse } from 'next/server';
import { exec } from 'child_process';
import util from 'util';

const execAsync = util.promisify(exec);

export const dynamic = 'force-dynamic';

interface AdbTestResponse {
  sucesso: boolean;
  dispositivoConectado: boolean;
  dispositivoNome?: string;
  comandoExecutado: string;
  saidaTerminal?: string;
  activityDisparada?: string;
  statusResultado?: string;
  screenshotBase64?: string;
  erro?: string;
  guiaEducativo: {
    categoria: string;
    oQueAconteceu: string;
    criterioVulnerabilidade: string;
    passosManuais: string[];
    recomendacaoCorrecao: string;
    referenciaOwasp: string;
  };
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { comando, scheme, host, component, packageId } = body;

    // 1. Verifica dispositivos ADB conectados
    let deviceName = '';
    let hasDevice = false;

    try {
      const { stdout: devicesOut } = await execAsync('adb devices -l');
      const lines = devicesOut.trim().split('\n').slice(1).filter((l) => l.trim().length > 0);
      const authorizedDevice = lines.find((l) => l.includes('device '));

      if (authorizedDevice) {
        hasDevice = true;
        const parts = authorizedDevice.split(/\s+/);
        const serial = parts[0];
        const modelMatch = authorizedDevice.match(/model:([^\s]+)/);
        const model = modelMatch ? modelMatch[1] : 'Android Device';
        deviceName = `${model} (${serial})`;
      } else if (lines.some((l) => l.includes('unauthorized'))) {
        return NextResponse.json({
          sucesso: false,
          dispositivoConectado: false,
          erro: 'Dispositivo detectado mas "NÃO AUTORIZADO". Desbloqueie a tela do celular e clique em "Permitir depuração USB".',
          guiaEducativo: gerarGuiaEducativo(scheme, component),
        });
      }
    } catch {
      hasDevice = false;
    }

    if (!hasDevice) {
      return NextResponse.json({
        sucesso: false,
        dispositivoConectado: false,
        erro: 'Nenhum dispositivo Android conectado via USB com depuração ativada. Conecte o aparelho e execute "adb devices".',
        comandoExecutado: comando || 'adb shell am start ...',
        guiaEducativo: gerarGuiaEducativo(scheme, component),
      });
    }

    // 2. Monta o comando seguro para execução
    const cmdToRun = comando || `adb shell am start -W -a android.intent.action.VIEW -d "${scheme}://test" -p ${packageId || 'dif.tech.plata'}`;

    // 3. Executa no dispositivo
    let saidaTerminal = '';
    let activityDisparada = '';
    let statusResultado = '';

    try {
      const { stdout, stderr } = await execAsync(cmdToRun, { timeout: 12000 });
      saidaTerminal = stdout || stderr;

      const actMatch = saidaTerminal.match(/Activity:\s+([^\s\n]+)/);
      if (actMatch) activityDisparada = actMatch[1];

      const statusMatch = saidaTerminal.match(/Status:\s+([^\s\n]+)/);
      if (statusMatch) statusResultado = statusMatch[1];
    } catch (e: any) {
      saidaTerminal = e.stdout || e.stderr || e.message;
    }

    // 4. Captura screenshot instantâneo em Base64 para exibir na tela
    let screenshotBase64: string | undefined;
    try {
      const { stdout: imgBuf } = await execAsync('adb exec-out screencap -p', {
        encoding: 'buffer',
        maxBuffer: 10 * 1024 * 1024,
        timeout: 8000,
      });
      if (imgBuf && imgBuf.length > 5000) {
        screenshotBase64 = `data:image/png;base64,${imgBuf.toString('base64')}`;
      }
    } catch {}

    const response: AdbTestResponse = {
      sucesso: true,
      dispositivoConectado: true,
      dispositivoNome: deviceName,
      comandoExecutado: cmdToRun,
      saidaTerminal: saidaTerminal.trim(),
      activityDisparada,
      statusResultado,
      screenshotBase64,
      guiaEducativo: gerarGuiaEducativo(scheme, component, statusResultado, activityDisparada),
    };

    return NextResponse.json(response);
  } catch (err: any) {
    return NextResponse.json({ error: err.message }, { status: 500 });
  }
}

function gerarGuiaEducativo(
  scheme?: string,
  component?: string,
  status?: string,
  activityOpened?: string
) {
  const isCustom = scheme && !scheme.startsWith('http');
  const isSuccess = status === 'ok';

  return {
    categoria: isCustom ? 'Custom Scheme Intent Hijacking (CWE-926)' : 'Exported Activity Direct Invocation (CWE-926)',
    oQueAconteceu: isSuccess
      ? `O intent foi entregue com sucesso pelo Android para a Activity [${activityOpened || component || 'Alvo'}]. O sistema respondeu com Status: OK.`
      : 'O comando foi emitido via ADB para testar a resposta do componente no aparelho físico.',
    criterioVulnerabilidade: isCustom
      ? `Esquemas customizados como "${scheme}://" não suportam Digital Asset Links (autoVerify="true"). Se esse esquema processar tokens de sessão, callbacks de autenticação OAuth ou transações bancárias sem exigir reautenticação biométrica, qualquer app malicioso no mesmo dispositivo pode declarar o mesmo esquema para interceptar os dados.`
      : `Componentes com android:exported="true" e sem permissões declaradas podem ser instanciados livremente via IPC. Para haver impacto em Bug Bounty, a tela deve permitir burlar o login (Auth Bypass) ou acessar dados sensíveis desprotegidos.`,
    passosManuais: [
      'Conecte o smartphone no computador com a Depuração USB ativada.',
      `Execute no terminal: adb shell am start -W -a android.intent.action.VIEW -d "${scheme || 'scheme'}://oauth_callback?token=HACKERONE_POC" -p dif.tech.plata`,
      'Observe o comportamento na tela do aparelho: verifique se o app abriu uma tela interna sem pedir PIN/biometria, ou se exibiu erro de autenticação.',
      'Analise o log do sistema em tempo real: adb logcat | grep -i "dif.tech.plata"',
    ],
    recomendacaoCorrecao: isCustom
      ? 'Migre o fluxo de autenticação para Android App Links (HTTPS) com validação de domínio via Digital Asset Links (/.well-known/assetlinks.json) com autoVerify="true". Caso use custom scheme, valide a assinatura do chamador via getCallingPackage() e PackageManager.'
      : 'Defina android:exported="false" caso o componente não precise receber requisições de outros aplicativos, ou proteja-o com uma permissão de nível "signature" (android:protectionLevel="signature").',
    referenciaOwasp: 'OWASP MASTG: MASTG-TEST-0028 (Testing Deep Links) & MASTG-TEST-0027 (Testing for IPC Injections).',
  };
}
