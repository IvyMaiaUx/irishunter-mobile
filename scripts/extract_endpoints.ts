import fs from 'fs';
import JSZip from 'jszip';

async function main() {
  const apkPath = 'C:\\Users\\Ivy Maia\\Desktop\\apks\\dif.tech.plata.apk';
  const data = fs.readFileSync(apkPath);
  const zip = await JSZip.loadAsync(data);

  const dexFiles = Object.keys(zip.files).filter(f => f.endsWith('.dex'));
  console.log(`Encontrados ${dexFiles.length} arquivos DEX.`);

  const endpoints = new Set<string>();
  const hosts = new Set<string>();

  for (const dex of dexFiles) {
    const buf = await zip.files[dex].async('nodebuffer');
    const content = buf.toString('latin1');
    
    // Regex para URLs http/https
    const matches = content.match(/https?:\/\/[a-zA-Z0-9_\-\.]+\.[a-zA-Z]{2,}(:\d+)?(\/[a-zA-Z0-9_\-\.\/\?%&=]*)?/g) || [];
    for (const m of matches) {
      if (
        m.includes('plata') ||
        m.includes('platacard') ||
        m.includes('bancoplata') ||
        m.includes('dif.tech') ||
        m.includes('bplt')
      ) {
        endpoints.add(m);
        try {
          const u = new URL(m);
          hosts.add(u.hostname);
        } catch {}
      }
    }
  }

  console.log('\n=== HOSTS / SUBDOMÍNIOS DA EMPRESA (' + hosts.size + ') ===');
  Array.from(hosts).sort().forEach(h => console.log('  ->', h));

  console.log('\n=== ENDPOINTS INTERNOS DE API (' + endpoints.size + ') ===');
  Array.from(endpoints).slice(0, 30).forEach(ep => console.log('  *', ep));
}

main().catch(console.error);

async function checkSecretsAndTokens() {
  const apkPath = 'C:\\Users\\Ivy Maia\\Desktop\\apks\\dif.tech.plata.apk';
  const data = fs.readFileSync(apkPath);
  const zip = await JSZip.loadAsync(data);
  const dexFiles = Object.keys(zip.files).filter(f => f.endsWith('.dex'));

  const fbs = new Set<string>();
  const s3s = new Set<string>();
  const gkeys = new Set<string>();
  const apiPaths = new Set<string>();

  for (const dex of dexFiles) {
    const buf = await zip.files[dex].async('nodebuffer');
    const str = buf.toString('latin1');
    
    (str.match(/https?:\/\/[a-z0-9\-_]+\.firebaseio\.com/gi) || []).forEach(x => fbs.add(x));
    (str.match(/https?:\/\/[a-z0-9\-_]+\.s3[a-z0-9\-_.]*\.amazonaws\.com/gi) || []).forEach(x => s3s.add(x));
    (str.match(/AIza[0-9A-Za-z\-_]{35}/g) || []).forEach(x => gkeys.add(x));
    (str.match(/\/(api|v1|v2|v3|auth|auth-service|file-service|onboarding|kyc)\/[a-zA-Z0-9_\-\/]+/g) || []).forEach(x => {
      if (x.length < 50) apiPaths.add(x);
    });
  }

  console.log('\n=== FIREBASE DATABASES ===', Array.from(fbs));
  console.log('=== S3 BUCKETS ===', Array.from(s3s));
  console.log('=== GOOGLE API KEYS ===', Array.from(gkeys));
  console.log('=== ROTAS DE API DETECTADAS (' + apiPaths.size + ') ===');
  Array.from(apiPaths).slice(0, 20).forEach(p => console.log('  ->', p));
}

checkSecretsAndTokens().catch(console.error);
