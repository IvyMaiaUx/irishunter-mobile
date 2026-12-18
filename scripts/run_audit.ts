import fs from 'fs';
import JSZip from 'jszip';
import { parseAxmlManifest } from '../src/lib/axml-parser';

async function main() {
  const apkPath = 'C:\\Users\\Ivy Maia\\Desktop\\apks\\dif.tech.plata.apk';
  const data = fs.readFileSync(apkPath);
  console.log('APK lido com sucesso:', (data.length / (1024 * 1024)).toFixed(2), 'MB');

  const zip = await JSZip.loadAsync(data);
  const manifestEntry = zip.file('AndroidManifest.xml');
  if (manifestEntry) {
    const buf = await manifestEntry.async('nodebuffer');
    const axml = parseAxmlManifest(buf);
    console.log('\n========================================');
    console.log('=== METADADOS BÁSICOS ===');
    console.log('Package ID:', axml.packageId);
    console.log('Version Name:', axml.versionName);
    console.log('Version Code:', axml.versionCode);
    console.log('Debuggable:', axml.debuggable);
    console.log('Allow Backup:', axml.allowBackup);

    console.log('\n=== COMPONENTES EXPORTADOS (' + axml.componentesExportados.length + ') ===');
    axml.componentesExportados.forEach(c => {
      console.log(`- [${c.tipo.toUpperCase()}] ${c.name} (exported=${c.exported}${c.permission ? `, permission=${c.permission}` : ', SEM PERMISSÃO'})`);
    });

    console.log('\n=== PERMISSÕES DECLARADAS (' + axml.permissoes.length + ') ===');
    axml.permissoes.forEach(p => console.log('  *', p));

    console.log('\n=== DEEP LINKS ENCONTRADOS (' + axml.deepLinks.length + ') ===');
    axml.deepLinks.forEach((dl, i) => {
      console.log(`[${i + 1}] Scheme: ${dl.scheme} | Host: ${dl.host || '*'} | Path: ${dl.path || dl.pathPrefix || '*'} | autoVerify: ${dl.autoVerify} | Component: ${dl.component}`);
      console.log(`    Comando ADB: ${dl.testCommand}`);
    });

    if (axml.xmlText) {
      fs.writeFileSync('C:\\Users\\Ivy Maia\\Desktop\\apks\\dif.tech.plata.manifest.xml', axml.xmlText, 'utf8');
      console.log('\nManifesto XML salvo em: C:\\Users\\Ivy Maia\\Desktop\\apks\\dif.tech.plata.manifest.xml');
    }
  }
}

main().catch(console.error);
