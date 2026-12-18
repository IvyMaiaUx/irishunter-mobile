import fs from 'fs';
import JSZip from 'jszip';

async function main() {
  const apkPath = 'C:\\Users\\Ivy Maia\\Desktop\\apks\\dif.tech.plata.apk';
  const data = fs.readFileSync(apkPath);
  const zip = await JSZip.loadAsync(data);
  const dex = zip.files['classes2.dex'];
  if (!dex) {
    console.log('classes2.dex not found');
    return;
  }
  const buf = await dex.async('nodebuffer');
  const str = buf.toString('latin1');
  const tokenHeader = 'eyJhbGciOiJIUzI1NiJ9';
  const idx = str.indexOf(tokenHeader);
  if (idx !== -1) {
    console.log('Encontrado token no offset:', idx);
    const slice = str.slice(Math.max(0, idx - 300), Math.min(str.length, idx + 500));
    console.log('Snippet limpo:');
    console.log(slice.replace(/[^\x20-\x7E\n]/g, ' '));
  } else {
    console.log('Token nao encontrado em classes2.dex');
  }
}

main().catch(console.error);
