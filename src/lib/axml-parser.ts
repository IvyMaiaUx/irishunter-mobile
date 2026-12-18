/**
 * Parser Nativo de Android Binary XML (AXML)
 * Decodifica o AndroidManifest.xml binário compilado diretamente em memória.
 */

export interface ParsedDeepLink {
  component: string;
  scheme: string;
  host?: string;
  path?: string;
  pathPrefix?: string;
  autoVerify: boolean;
  actions: string[];
  categories: string[];
  isCustomScheme: boolean;
  testCommand: string;
}

export interface ParsedComponent {
  tipo: 'activity' | 'activity-alias' | 'service' | 'receiver' | 'provider';
  name: string;
  exported: boolean;
  permission?: string;
}

export interface AxmlParseResult {
  sucesso: boolean;
  xmlText: string;
  packageId?: string;
  versionName?: string;
  versionCode?: string;
  debuggable: boolean;
  allowBackup: boolean;
  componentesExportados: ParsedComponent[];
  deepLinks: ParsedDeepLink[];
  permissoes: string[];
}

export function parseAxmlManifest(buf: Buffer): AxmlParseResult {
  const result: AxmlParseResult = {
    sucesso: false,
    xmlText: '',
    debuggable: false,
    allowBackup: false,
    componentesExportados: [],
    deepLinks: [],
    permissoes: [],
  };

  try {
    if (buf.length < 32 || buf.readUInt32LE(0) !== 0x00080003) {
      // Se não for AXML binário (já for texto UTF-8), tenta extrair texto direto
      const txt = buf.toString('utf-8');
      if (txt.includes('<manifest')) {
        result.sucesso = true;
        result.xmlText = txt;
        return result;
      }
      return result;
    }

    let offset = 8;
    const chunkType = buf.readUInt32LE(offset);
    if (chunkType !== 0x001c0001) return result; // RES_STRING_POOL_TYPE

    const poolChunkSize = buf.readUInt32LE(offset + 4);
    const stringCount = buf.readUInt32LE(offset + 8);
    const flags = buf.readUInt32LE(offset + 16);
    const isUtf8 = (flags & (1 << 8)) !== 0;
    const stringsStart = offset + buf.readUInt32LE(offset + 20);

    // Extrai offsets das strings
    const stringOffsets: number[] = [];
    for (let i = 0; i < stringCount; i++) {
      stringOffsets.push(buf.readUInt32LE(offset + 28 + i * 4));
    }

    // Decodifica a tabela de strings
    const stringPool: string[] = [];
    for (let i = 0; i < stringCount; i++) {
      const strOffset = stringsStart + stringOffsets[i];
      if (strOffset >= buf.length) {
        stringPool.push('');
        continue;
      }

      if (isUtf8) {
        // UTF-8 AXML string
        let lenOffset = strOffset;
        let charLen = buf[lenOffset++];
        if (charLen & 0x80) lenOffset++;
        let byteLen = buf[lenOffset++];
        if (byteLen & 0x80) lenOffset++;

        const end = Math.min(lenOffset + byteLen, buf.length);
        stringPool.push(buf.toString('utf-8', lenOffset, end));
      } else {
        // UTF-16LE AXML string
        let lenOffset = strOffset;
        let charLen = buf.readUInt16LE(lenOffset);
        lenOffset += 2;
        if (charLen & 0x8000) lenOffset += 2;

        const byteLen = charLen * 2;
        const end = Math.min(lenOffset + byteLen, buf.length);
        stringPool.push(buf.toString('utf16le', lenOffset, end));
      }
    }

    // Agora varre os nós XML
    offset += poolChunkSize;
    let xmlOutput = '';
    let indent = 0;

    let currentComponent: ParsedComponent | null = null;
    let currentIntentFilter: {
      autoVerify: boolean;
      actions: string[];
      categories: string[];
      schemes: string[];
      hosts: string[];
      paths: string[];
      pathPrefixes: string[];
    } | null = null;

    while (offset < buf.length - 8) {
      const type = buf.readUInt32LE(offset);
      const size = buf.readUInt32LE(offset + 4);
      if (size <= 0) break;

      if (type === 0x00100102) {
        // RES_XML_START_ELEMENT_TYPE
        const nameIdx = buf.readInt32LE(offset + 20);
        const tagName = nameIdx >= 0 && nameIdx < stringPool.length ? stringPool[nameIdx] : 'tag';
        const attrStart = buf.readUInt16LE(offset + 24);
        const attrSize = buf.readUInt16LE(offset + 26);
        const attrCount = buf.readUInt16LE(offset + 28);

        const attributes: Record<string, string> = {};
        let attrOffset = offset + 36;

        for (let i = 0; i < attrCount; i++) {
          if (attrOffset + 20 > buf.length) break;
          const attrNameIdx = buf.readInt32LE(attrOffset + 4);
          const rawValueIdx = buf.readInt32LE(attrOffset + 8);
          const typedValType = buf.readUInt8(attrOffset + 15);
          const typedValData = buf.readInt32LE(attrOffset + 16);

          const attrName = attrNameIdx >= 0 && attrNameIdx < stringPool.length ? stringPool[attrNameIdx] : `attr_${i}`;
          let attrVal = '';

          if (rawValueIdx >= 0 && rawValueIdx < stringPool.length) {
            attrVal = stringPool[rawValueIdx];
          } else if (typedValType === 0x12) {
            // TYPE_INT_BOOLEAN
            attrVal = typedValData !== 0 ? 'true' : 'false';
          } else if (typedValType === 0x10) {
            // TYPE_INT_DEC
            attrVal = typedValData.toString();
          } else if (typedValType === 0x11) {
            // TYPE_INT_HEX
            attrVal = `0x${typedValData.toString(16)}`;
          } else if (typedValType === 0x01) {
            // TYPE_REFERENCE
            attrVal = `@0x${typedValData.toString(16)}`;
          }

          attributes[attrName] = attrVal;
          attrOffset += attrSize > 0 ? attrSize : 20;
        }

        // Reconhece permissões
        if (tagName === 'uses-permission' && attributes['name']) {
          result.permissoes.push(attributes['name']);
        }

        // Reconhece package e flags
        if (tagName === 'manifest') {
          if (attributes['package']) result.packageId = attributes['package'];
          if (attributes['versionName']) result.versionName = attributes['versionName'];
          if (attributes['versionCode']) result.versionCode = attributes['versionCode'];
        }

        if (tagName === 'application') {
          if (attributes['debuggable'] === 'true') result.debuggable = true;
          if (attributes['allowBackup'] === 'true') result.allowBackup = true;
        }

        // Componentes Android
        if (['activity', 'activity-alias', 'service', 'receiver', 'provider'].includes(tagName)) {
          const name = attributes['name'] || 'UnknownComponent';
          // Se android:exported está explícito
          let exported = attributes['exported'] === 'true';
          currentComponent = {
            tipo: tagName as any,
            name,
            exported,
            permission: attributes['permission'],
          };
        }

        // Intent Filter
        if (tagName === 'intent-filter') {
          currentIntentFilter = {
            autoVerify: attributes['autoVerify'] === 'true',
            actions: [],
            categories: [],
            schemes: [],
            hosts: [],
            paths: [],
            pathPrefixes: [],
          };
        }

        // Dentro de intent-filter
        if (currentIntentFilter) {
          if (tagName === 'action' && attributes['name']) {
            currentIntentFilter.actions.push(attributes['name']);
          }
          if (tagName === 'category' && attributes['name']) {
            currentIntentFilter.categories.push(attributes['name']);
          }
          if (tagName === 'data') {
            if (attributes['scheme']) currentIntentFilter.schemes.push(attributes['scheme']);
            if (attributes['host']) currentIntentFilter.hosts.push(attributes['host']);
            if (attributes['path']) currentIntentFilter.paths.push(attributes['path']);
            if (attributes['pathPrefix']) currentIntentFilter.pathPrefixes.push(attributes['pathPrefix']);
          }
        }

        // Gera XML limpo
        const attrStr = Object.entries(attributes)
          .map(([k, v]) => `android:${k}="${v}"`)
          .join(' ');
        xmlOutput += `${'  '.repeat(indent)}<${tagName}${attrStr ? ' ' + attrStr : ''}>\n`;
        indent++;
      } else if (type === 0x00100103) {
        // RES_XML_END_ELEMENT_TYPE
        const nameIdx = buf.readInt32LE(offset + 20);
        const tagName = nameIdx >= 0 && nameIdx < stringPool.length ? stringPool[nameIdx] : 'tag';
        indent = Math.max(0, indent - 1);
        xmlOutput += `${'  '.repeat(indent)}</${tagName}>\n`;

        // Fechamento de intent-filter
        if (tagName === 'intent-filter' && currentIntentFilter && currentComponent) {
          // Se tiver intent-filter, no Android tradicional o componente pode ser exportado por padrão se não for false
          if (currentComponent.exported || currentIntentFilter.schemes.length > 0) {
            // Cria os Deep Links estruturados
            for (const sch of currentIntentFilter.schemes) {
              const isCustom = sch !== 'http' && sch !== 'https';
              const hosts = currentIntentFilter.hosts.length > 0 ? currentIntentFilter.hosts : [undefined];
              const paths =
                currentIntentFilter.paths.length > 0
                  ? currentIntentFilter.paths
                  : currentIntentFilter.pathPrefixes.length > 0
                  ? currentIntentFilter.pathPrefixes
                  : [undefined];

              for (const h of hosts) {
                for (const p of paths) {
                  let uri = `${sch}://`;
                  if (h) uri += h;
                  if (p) uri += p.startsWith('/') ? p : `/${p}`;
                  if (!h && !p) uri += 'oauth_callback';

                  const pkg = result.packageId || 'com.alvo';
                  const cleanActivity = currentComponent.name.replace(/^(ACTIVITY|SERVICE|RECEIVER|PROVIDER):\s*/i, '').trim();
                  const targetComp = cleanActivity.startsWith('.') ? `${pkg}${cleanActivity}` : cleanActivity.includes('.') ? cleanActivity : `${pkg}.${cleanActivity}`;
                  const testCommand = `adb shell am start -W -a android.intent.action.VIEW -d "${uri}?token=hackerone_poc" -p ${pkg}`;

                  result.deepLinks.push({
                    component: currentComponent.name,
                    scheme: sch,
                    host: h,
                    path: p,
                    pathPrefix: currentIntentFilter.pathPrefixes[0],
                    autoVerify: currentIntentFilter.autoVerify,
                    actions: [...currentIntentFilter.actions],
                    categories: [...currentIntentFilter.categories],
                    isCustomScheme: isCustom,
                    testCommand,
                  });
                }
              }
            }
          }
          currentIntentFilter = null;
        }

        // Fechamento de Componente
        if (['activity', 'activity-alias', 'service', 'receiver', 'provider'].includes(tagName)) {
          if (currentComponent && currentComponent.exported) {
            result.componentesExportados.push(currentComponent);
          }
          currentComponent = null;
        }
      }

      offset += size;
    }

    result.sucesso = true;
    result.xmlText = xmlOutput;
  } catch (err: any) {
    result.sucesso = false;
  }

  return result;
}
