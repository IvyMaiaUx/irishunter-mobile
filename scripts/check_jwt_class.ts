import fs from 'fs';
import JSZip from 'jszip';

async function main() {
  const apkPath = 'C:\\Users\\Ivy Maia\\Desktop\\apks\\dif.tech.plata.apk';
  const data = fs.readFileSync(apkPath);
  const zip = await JSZip.loadAsync(data);
  const buf = await zip.files['classes2.dex'].async('nodebuffer');
  const str = buf.toString('latin1');
  
  const idx = str.indexOf('eyJhbGciOiJIUzI1NiJ9');
  const slice = str.slice(Math.max(0, idx - 600), Math.min(str.length, idx + 600));
  const words = slice.match(/[A-Za-z0-9_\-\.\$\/]{4,}/g) || [];
  console.log('Words:', words);
}

main().catch(console.error);
