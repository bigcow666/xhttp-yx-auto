// Cloudflare Worker - 简化版优选工具
// 仅保留优选域名、优选IP、GitHub、上报和节点生成功能
// 修复记录：已修正 VMess 协议下节点名称包含中文导致 Error 1101 的问题

// 默认配置
let customPreferredIPs = [];
let customPreferredDomains = [];
let epd = true;  // 启用优选域名
let epi = true;  // 启用优选IP
let egi = true;  // 启用GitHub优选
let ev = true;   // 启用VLESS协议
let et = false;  // 启用Trojan协议
let vm = false;  // 启用VMess协议
let transport = 'ws';  // 传输协议：ws 或 xhttp
let scu = 'https://url.v1.mk/sub';  // 订阅转换地址

const CF_HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];
const CF_HTTPS_PORTS = [443, 2053, 2083, 2087, 2096, 8443];
const XHTTP_MODES = new Set(['auto', 'packet-up', 'stream-up', 'stream-one']);
const XHTTP_DEFAULT_ALPN = 'h2';

// 默认优选域名列表
const directDomains = [
    { name: "带宽特化-vip.cf.3666888.xyz", domain: "vip.cf.3666888.xyz" },
    { name: "带宽特化-cdn.262832.xyz", domain: "cdn.262832.xyz" },
    { name: "带宽特化-staticdelivery.nexusmods.com", domain: "staticdelivery.nexusmods.com" },
    { name: "带宽特化-freeyx.cloudflare88.eu.org", domain: "freeyx.cloudflare88.eu.org" },
    { name: "带宽特化-www.shopify.com", domain: "www.shopify.com" },
    { domain: "store.ubi.com" },
    { domain: "saas.sin.fan" },
    { domain: "youxuan.cf.090227.xyz" },
    { domain: "cf.090227.xyz" },
    { domain: "cf.0sm.com" },
    { domain: "ct.cloudflare.byoip.top" },
    { domain: "cfip.1323123.xyz" },
    { domain: "cf.877771.xyz" },
    { name: "cloudflare.182682.xyz", domain: "cloudflare.182682.xyz" },
    { domain: "cloudflare-ip.mofashi.ltd" },
    { domain: "cf.zhetengsha.eu.org" },
    { domain: "xn--b6gac.eu.org" }
];

// 默认优选IP来源URL
const defaultIPURL = 'https://raw.githubusercontent.com/qwer-search/bestip/refs/heads/main/kejilandbestip.txt';

// UUID验证
function isValidUUID(str) {
    const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    return uuidRegex.test(str);
}

// 从环境变量获取配置
function getConfigValue(key, defaultValue) {
    return defaultValue || '';
}

function normalizeTransport(value) {
    return value === 'xhttp' ? 'xhttp' : 'ws';
}

function normalizeXhttpMode(value) {
    return XHTTP_MODES.has(value) ? value : 'auto';
}

function normalizeXhttpPadding(value) {
    if (!value) return '';
    const normalized = String(value).trim();
    const match = normalized.match(/^(\d+)(?:-(\d+))?$/);
    if (!match) return '';
    const min = Number(match[1]);
    const max = Number(match[2] || match[1]);
    if (!Number.isSafeInteger(min) || !Number.isSafeInteger(max) || min < 0 || max < min || max > 4096) {
        return '';
    }
    return match[2] ? `${min}-${max}` : `${min}`;
}

function applyTransportParams(params, transportValue, xhttpMode) {
    params.set('type', transportValue);
    if (transportValue === 'xhttp') {
        params.set('mode', xhttpMode);
    }
}

function applyTransportConfig(config, transportValue, xhttpMode) {
    config.net = transportValue;
    if (transportValue === 'xhttp') {
        config.mode = xhttpMode;
    }
}

function formatLinkHost(host) {
    if (!host) return '';
    const normalized = String(host).replace(/^\[|\]$/g, '');
    return normalized.includes(':') ? `[${normalized}]` : normalized;
}

function buildNodeParams({ tls, host, path, transportValue, xhttpMode, xhttpPadding = '', includeEncryption = true }) {
    const params = new URLSearchParams();
    if (includeEncryption) {
        params.set('encryption', 'none');
    }
    params.set('security', tls ? 'tls' : 'none');
    if (tls) {
        params.set('sni', host);
        params.set('fp', 'chrome');
    }
    applyTransportParams(params, transportValue, xhttpMode);
    if (transportValue === 'xhttp' && tls) {
        params.set('alpn', XHTTP_DEFAULT_ALPN);
    }
    const normalizedPadding = normalizeXhttpPadding(xhttpPadding);
    if (transportValue === 'xhttp' && normalizedPadding) {
        params.set('x_padding_bytes', normalizedPadding);
        params.set('extra', JSON.stringify({ xPaddingBytes: normalizedPadding }));
    }
    params.set('host', host);
    params.set('path', path || '/');
    return params;
}

function parseOptimizedAddress(rawAddress, defaultPort = 443) {
    if (!rawAddress) return null;
    const raw = String(rawAddress).trim();
    if (!raw) return null;

    const hashIndex = raw.indexOf('#');
    const hostPart = hashIndex > -1 ? raw.slice(0, hashIndex).trim() : raw;
    const remark = hashIndex > -1 ? raw.slice(hashIndex + 1).trim() : '';

    let host = '';
    let port = defaultPort;

    if (hostPart.startsWith('[')) {
        const match = hostPart.match(/^\[([^\]]+)\](?::(\d+))?$/);
        if (!match) return null;
        host = match[1];
        port = parseInt(match[2] || defaultPort, 10);
    } else {
        const colonCount = (hostPart.match(/:/g) || []).length;
        if (colonCount >= 2) {
            host = hostPart;
        } else {
            const match = hostPart.match(/^(.+?)(?::(\d+))?$/);
            if (!match) return null;
            host = match[1];
            port = parseInt(match[2] || defaultPort, 10);
        }
    }

    if (!host || Number.isNaN(port)) return null;
    return { ip: host, port, name: remark || host };
}

function parseGeneratedProxyLink(link) {
    const node = parseNodeLink(link);
    if (!node) return null;

    return {
        ...node,
        name: node.name || '节点',
        host: node.host || node.server,
        sni: node.sni || node.host || node.server,
        path: node.path || '/',
        security: node.security || 'none',
        type: normalizeTransport(node.type),
        mode: normalizeXhttpMode(node.mode),
        alpn: node.alpn || '',
        fp: node.fp || ''
    };
}

function yamlQuote(value) {
    return JSON.stringify(String(value ?? ''));
}

function safeDecodePathSegment(value) {
    try {
        return decodeURIComponent(value);
    } catch (error) {
        return value;
    }
}

// 获取动态IP列表（支持IPv4/IPv6和运营商筛选）
async function fetchDynamicIPs(ipv4Enabled = true, ipv6Enabled = true, ispMobile = true, ispUnicom = true, ispTelecom = true) {
    const v4Url = "https://www.wetest.vip/page/cloudflare/address_v4.html";
    const v6Url = "https://www.wetest.vip/page/cloudflare/address_v6.html";
    let results = [];

    try {
        const fetchPromises = [];
        if (ipv4Enabled) {
            fetchPromises.push(fetchAndParseWetest(v4Url));
        } else {
            fetchPromises.push(Promise.resolve([]));
        }
        if (ipv6Enabled) {
            fetchPromises.push(fetchAndParseWetest(v6Url));
        } else {
            fetchPromises.push(Promise.resolve([]));
        }

        const [ipv4List, ipv6List] = await Promise.all(fetchPromises);
        results = [...ipv4List, ...ipv6List];

        // 按运营商筛选
        if (results.length > 0) {
            results = results.filter(item => {
                const isp = item.isp || '';
                if (isp.includes('移动') && !ispMobile) return false;
                if (isp.includes('联通') && !ispUnicom) return false;
                if (isp.includes('电信') && !ispTelecom) return false;
                return true;
            });
        }

        return results.length > 0 ? results : [];
    } catch (e) {
        return [];
    }
}

// 解析wetest页面
async function fetchAndParseWetest(url) {
    try {
        const response = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0' } });
        if (!response.ok) return [];
        const html = await response.text();
        const results = [];
        const rowRegex = /<tr[\s\S]*?<\/tr>/g;
        const cellRegex = /<td data-label="线路名称">(.+?)<\/td>[\s\S]*?<td data-label="优选地址">([\d.:a-fA-F]+)<\/td>[\s\S]*?<td data-label="数据中心">(.+?)<\/td>/;

        let match;
        while ((match = rowRegex.exec(html)) !== null) {
            const rowHtml = match[0];
            const cellMatch = rowHtml.match(cellRegex);
            if (cellMatch && cellMatch[1] && cellMatch[2]) {
                const colo = cellMatch[3] ? cellMatch[3].trim().replace(/<.*?>/g, '') : '';
                results.push({
                    isp: cellMatch[1].trim().replace(/<.*?>/g, ''),
                    ip: cellMatch[2].trim(),
                    colo: colo
                });
            }
        }
        return results;
    } catch (error) {
        return [];
    }
}

// 整理成数组
async function 整理成数组(内容) {
    var 替换后的内容 = 内容.replace(/[	"'\r\n]+/g, ',').replace(/,+/g, ',');
    if (替换后的内容.charAt(0) == ',') 替换后的内容 = 替换后的内容.slice(1);
    if (替换后的内容.charAt(替换后的内容.length - 1) == ',') 替换后的内容 = 替换后的内容.slice(0, 替换后的内容.length - 1);
    const 地址数组 = 替换后的内容.split(',');
    return 地址数组;
}

// 请求优选API
async function 请求优选API(urls, 默认端口 = '443', 超时时间 = 3000) {
    if (!urls?.length) return [];
    const results = new Set();
    await Promise.allSettled(urls.map(async (url) => {
        try {
            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), 超时时间);
            const response = await fetch(url, { signal: controller.signal });
            clearTimeout(timeoutId);
            let text = '';
            try {
                const buffer = await response.arrayBuffer();
                const contentType = (response.headers.get('content-type') || '').toLowerCase();
                const charset = contentType.match(/charset=([^\s;]+)/i)?.[1]?.toLowerCase() || '';

                // 根据 Content-Type 响应头判断编码优先级
                let decoders = ['utf-8', 'gb2312']; // 默认优先 UTF-8
                if (charset.includes('gb') || charset.includes('gbk') || charset.includes('gb2312')) {
                    decoders = ['gb2312', 'utf-8']; // 如果明确指定 GB 系编码，优先尝试 GB2312
                }

                // 尝试多种编码解码
                let decodeSuccess = false;
                for (const decoder of decoders) {
                    try {
                        const decoded = new TextDecoder(decoder).decode(buffer);
                        // 验证解码结果的有效性
                        if (decoded && decoded.length > 0 && !decoded.includes('\ufffd')) {
                            text = decoded;
                            decodeSuccess = true;
                            break;
                        } else if (decoded && decoded.length > 0) {
                            // 如果有替换字符 (U+FFFD)，说明编码不匹配，继续尝试下一个编码
                            continue;
                        }
                    } catch (e) {
                        // 该编码解码失败，尝试下一个
                        continue;
                    }
                }

                // 如果所有编码都失败或无效，尝试 response.text()
                if (!decodeSuccess) {
                    text = await response.text();
                }

                // 如果返回的是空或无效数据，返回
                if (!text || text.trim().length === 0) {
                    return;
                }
            } catch (e) {
                console.error('Failed to decode response:', e);
                return;
            }
            const lines = text.trim().split('\n').map(l => l.trim()).filter(l => l);
            const isCSV = lines.length > 1 && lines[0].includes(',');
            const IPV6_PATTERN = /^[^\[\]]*:[^\[\]]*:[^\[\]]/;
            if (!isCSV) {
                lines.forEach(line => {
                    const hashIndex = line.indexOf('#');
                    const [hostPart, remark] = hashIndex > -1 ? [line.substring(0, hashIndex), line.substring(hashIndex)] : [line, ''];
                    let hasPort = false;
                    if (hostPart.startsWith('[')) {
                        hasPort = /\]:(\d+)$/.test(hostPart);
                    } else {
                        const colonIndex = hostPart.lastIndexOf(':');
                        hasPort = colonIndex > -1 && /^\d+$/.test(hostPart.substring(colonIndex + 1));
                    }
                    const port = new URL(url).searchParams.get('port') || 默认端口;
                    results.add(hasPort ? line : `${hostPart}:${port}${remark}`);
                });
            } else {
                const headers = lines[0].split(',').map(h => h.trim());
                const dataLines = lines.slice(1);
                if (headers.includes('IP地址') && headers.includes('端口') && headers.includes('数据中心')) {
                    const ipIdx = headers.indexOf('IP地址'), portIdx = headers.indexOf('端口');
                    const remarkIdx = headers.indexOf('国家') > -1 ? headers.indexOf('国家') :
                        headers.indexOf('城市') > -1 ? headers.indexOf('城市') : headers.indexOf('数据中心');
                    const tlsIdx = headers.indexOf('TLS');
                    dataLines.forEach(line => {
                        const cols = line.split(',').map(c => c.trim());
                        if (tlsIdx !== -1 && cols[tlsIdx]?.toLowerCase() !== 'true') return;
                        const wrappedIP = IPV6_PATTERN.test(cols[ipIdx]) ? `[${cols[ipIdx]}]` : cols[ipIdx];
                        results.add(`${wrappedIP}:${cols[portIdx]}#${cols[remarkIdx]}`);
                    });
                } else if (headers.some(h => h.includes('IP')) && headers.some(h => h.includes('延迟')) && headers.some(h => h.includes('下载速度'))) {
                    const ipIdx = headers.findIndex(h => h.includes('IP'));
                    const delayIdx = headers.findIndex(h => h.includes('延迟'));
                    const speedIdx = headers.findIndex(h => h.includes('下载速度'));
                    const port = new URL(url).searchParams.get('port') || 默认端口;
                    dataLines.forEach(line => {
                        const cols = line.split(',').map(c => c.trim());
                        const wrappedIP = IPV6_PATTERN.test(cols[ipIdx]) ? `[${cols[ipIdx]}]` : cols[ipIdx];
                        results.add(`${wrappedIP}:${port}#CF优选 ${cols[delayIdx]}ms ${cols[speedIdx]}MB/s`);
                    });
                }
            }
        } catch (e) { }
    }));
    return Array.from(results);
}

// 从GitHub获取优选IP（保留原有功能，同时支持优选API）
async function fetchAndParseNewIPs(piu) {
    const url = piu || defaultIPURL;
    try {
        const response = await fetch(url);
        if (!response.ok) return [];
        const text = await response.text();
        const results = [];
        const lines = text.trim().replace(/\r/g, "").split('\n');
        const regex = /^([^:]+):(\d+)#(.*)$/;

        for (const line of lines) {
            const trimmedLine = line.trim();
            if (!trimmedLine) continue;
            const match = trimmedLine.match(regex);
            if (match) {
                results.push({
                    ip: match[1],
                    port: parseInt(match[2], 10),
                    name: match[3].trim() || match[1]
                });
            }
        }
        return results;
    } catch (error) {
        return [];
    }
}

// 解析 Base64 订阅内容（支持 nodejs-argo 生成的订阅）
async function parseBase64Subscription(url) {
    try {
        const response = await fetch(url, {
            headers: { 'User-Agent': 'Mozilla/5.0' }
        });
        if (!response.ok) return null;

        let text = await response.text();

        // 尝试 Base64 解码
        try {
            const decoded = atob(text.trim());
            if (decoded.includes('://')) {
                text = decoded;
            }
        } catch (e) {
            // 不是 Base64，直接使用原文
        }

        // 检查是否包含节点协议
        if (!text.includes('vless://') && !text.includes('vmess://') && !text.includes('trojan://')) {
            return null;
        }

        // 解析节点
        const lines = text.split('\n').filter(line => line.trim());
        const nodes = [];

        for (const line of lines) {
            const nodeInfo = parseNodeLink(line.trim());
            if (nodeInfo) nodes.push(nodeInfo);
        }

        return nodes.length > 0 ? nodes : null;
    } catch (error) {
        console.error('解析 Base64 订阅失败:', error);
        return null;
    }
}

// 解析单个节点链接，提取关键信息
function parseNodeLink(link) {
    try {
        if (link.startsWith('vless://') || link.startsWith('trojan://')) {
            // 解析 VLESS/Trojan 格式: protocol://uuid@server:port?params#name
            const protocol = link.startsWith('vless://') ? 'vless' : 'trojan';
            const withoutProtocol = link.replace(/^(vless|trojan):\/\//, '');
            const [mainPart, fragment] = withoutProtocol.split('#');
            const [userAndServer, queryString] = mainPart.split('?');
            const [uuid, serverPart] = userAndServer.split('@');

            // 解析服务器和端口
            let server, port;
            if (serverPart.startsWith('[')) {
                // IPv6 格式
                const match = serverPart.match(/\[([^\]]+)\]:(\d+)/);
                if (match) {
                    server = match[1];
                    port = parseInt(match[2]);
                }
            } else {
                const parts = serverPart.split(':');
                server = parts[0];
                port = parseInt(parts[1] || '443');
            }

            // 解析查询参数
            const params = new URLSearchParams(queryString || '');
            const host = params.get('host') || server;
            const sni = params.get('sni') || host;
            const path = params.get('path') || '/';
            const security = params.get('security') || 'tls';
            const type = params.get('type') || 'ws';
            const mode = params.get('mode') || 'auto';
            const alpn = params.get('alpn') || '';
            const fp = params.get('fp') || '';
            let xhttpPadding = normalizeXhttpPadding(params.get('x_padding_bytes'));
            if (!xhttpPadding && params.get('extra')) {
                try {
                    const extra = JSON.parse(params.get('extra'));
                    xhttpPadding = normalizeXhttpPadding(extra && extra.xPaddingBytes);
                } catch (e) {
                    xhttpPadding = '';
                }
            }

            return {
                protocol,
                uuid,
                server,
                port,
                host,       // Argo 隧道域名
                sni,
                path: decodeURIComponent(path),
                security,
                type,
                mode,
                alpn,
                fp,
                xhttpPadding,
                name: fragment ? decodeURIComponent(fragment) : server
            };
        } else if (link.startsWith('vmess://')) {
            // 解析 VMess 格式: vmess://base64_json
            const base64Part = link.replace('vmess://', '');
            let jsonStr;
            try {
                // 处理可能包含中文的编码
                jsonStr = decodeURIComponent(atob(base64Part).split('').map(c =>
                    '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2)
                ).join(''));
            } catch (e) {
                jsonStr = atob(base64Part);
            }

            const config = JSON.parse(jsonStr);
            return {
                protocol: 'vmess',
                uuid: config.id,
                server: config.add,
                port: parseInt(config.port),
                host: config.host || config.add,
                sni: config.sni || config.host || config.add,
                path: config.path || '/',
                security: config.tls === 'tls' ? 'tls' : 'none',
                type: config.net || 'ws',
                mode: config.mode || 'auto',
                alpn: Array.isArray(config.alpn) ? config.alpn.join(',') : (config.alpn || ''),
                fp: config.fp || '',
                xhttpPadding: normalizeXhttpPadding(config.x_padding_bytes || (config.extra && config.extra.xPaddingBytes)),
                name: config.ps || config.add,
                aid: config.aid || '0'
            };
        }
    } catch (error) {
        console.error('解析节点链接失败:', error);
    }
    return null;
}

// 从解析的节点生成带优选 IP 的新节点
function generateLinksFromParsedNodes(parsedNodes, optimizedIPs, user, options = {}) {
    const links = [];
    const transportValue = normalizeTransport(options.transport);
    const xhttpMode = normalizeXhttpMode(options.xhttpMode);
    const requestedXhttpPadding = normalizeXhttpPadding(options.xhttpPadding);

    for (const node of parsedNodes) {
        // 使用第一个节点的 host/sni/path 作为模板
        const templateHost = node.host;
        const templateSni = node.sni;
        const templatePath = node.path;
        const templateUUID = user || node.uuid;
        const xhttpPadding = requestedXhttpPadding || node.xhttpPadding || '';

        for (const ipInfo of optimizedIPs) {
            const safeIP = formatLinkHost(ipInfo.ip);
            const port = ipInfo.port || 443;
            const ispName = ipInfo.isp || ipInfo.name || ipInfo.ip;
            const nodeName = `${ispName}-${port}`;

            const isTLS = CF_HTTPS_PORTS.includes(port);

            if (node.protocol === 'vless') {
                const params = buildNodeParams({ tls: isTLS, host: templateHost, path: templatePath, transportValue, xhttpMode, xhttpPadding });
                if (isTLS && templateSni) params.set('sni', templateSni);
                links.push(`vless://${templateUUID}@${safeIP}:${port}?${params.toString()}#${encodeURIComponent(nodeName)}`);
            } else if (node.protocol === 'trojan') {
                const params = buildNodeParams({ tls: isTLS, host: templateHost, path: templatePath, transportValue, xhttpMode, xhttpPadding, includeEncryption: false });
                if (isTLS && templateSni) params.set('sni', templateSni);
                links.push(`trojan://${templateUUID}@${safeIP}:${port}?${params.toString()}#${encodeURIComponent(nodeName + '-Trojan')}`);
            } else if (node.protocol === 'vmess') {
                const vmessConfig = {
                    v: "2",
                    ps: nodeName + '-VMess',
                    add: safeIP,
                    port: port.toString(),
                    id: templateUUID,
                    aid: "0",
                    scy: "auto",
                    net: transportValue,
                    type: "none",
                    host: templateHost,
                    path: templatePath,
                    tls: isTLS ? "tls" : "none"
                };
                if (isTLS) {
                    vmessConfig.sni = templateSni;
                    vmessConfig.fp = "chrome";
                    if (transportValue === 'xhttp') {
                        vmessConfig.alpn = XHTTP_DEFAULT_ALPN;
                    }
                }
                applyTransportConfig(vmessConfig, transportValue, xhttpMode);
                if (transportValue === 'xhttp' && xhttpPadding) {
                    vmessConfig.extra = { xPaddingBytes: xhttpPadding };
                }
                const jsonStr = JSON.stringify(vmessConfig);
                const vmessBase64 = btoa(encodeURIComponent(jsonStr).replace(/%([0-9A-F]{2})/g,
                    function toSolidBytes(match, p1) {
                        return String.fromCharCode('0x' + p1);
                    }));
                links.push(`vmess://${vmessBase64}`);
            }
        }

        // 只使用第一个节点作为模板（通常 vless/vmess/trojan 共用相同的 host/path）
        break;
    }

    return links;
}

// 生成VLESS链接
function generateLinksFromSource(list, user, workerDomain, disableNonTLS = false, customPath = '/', options = {}) {
    const links = [];
    const wsPath = customPath || '/';
    const proto = 'vless';
    const transportValue = normalizeTransport(options.transport);
    const defaultHttpsPorts = [443];
    const defaultHttpPorts = (disableNonTLS || transportValue === 'xhttp') ? [] : [80];
    const xhttpMode = normalizeXhttpMode(options.xhttpMode);
    const xhttpPadding = normalizeXhttpPadding(options.xhttpPadding);

    list.forEach(item => {
        let nodeNameBase = item.isp ? item.isp.replace(/\s/g, '_') : (item.name || item.domain || item.ip);
        if (item.colo && item.colo.trim()) {
            nodeNameBase = `${nodeNameBase}-${item.colo.trim()}`;
        }
        const safeIP = formatLinkHost(item.ip);

        let portsToGenerate = [];

        if (item.port) {
            const port = item.port;
            if (CF_HTTPS_PORTS.includes(port)) {
                portsToGenerate.push({ port: port, tls: true });
            } else if (CF_HTTP_PORTS.includes(port)) {
                if (transportValue !== 'xhttp') {
                    portsToGenerate.push({ port: port, tls: false });
                }
            } else {
                portsToGenerate.push({ port: port, tls: true });
            }
        } else {
            defaultHttpsPorts.forEach(port => {
                portsToGenerate.push({ port: port, tls: true });
            });
            defaultHttpPorts.forEach(port => {
                portsToGenerate.push({ port: port, tls: false });
            });
        }

        portsToGenerate.forEach(({ port, tls }) => {
            if (tls) {
                const wsNodeName = `${nodeNameBase}-${port}-${transportValue.toUpperCase()}-TLS`;
                const wsParams = buildNodeParams({ tls: true, host: workerDomain, path: wsPath, transportValue, xhttpMode, xhttpPadding });
                links.push(`${proto}://${user}@${safeIP}:${port}?${wsParams.toString()}#${encodeURIComponent(wsNodeName)}`);
            } else {
                const wsNodeName = `${nodeNameBase}-${port}-${transportValue.toUpperCase()}`;
                const wsParams = buildNodeParams({ tls: false, host: workerDomain, path: wsPath, transportValue, xhttpMode, xhttpPadding });
                links.push(`${proto}://${user}@${safeIP}:${port}?${wsParams.toString()}#${encodeURIComponent(wsNodeName)}`);
            }
        });
    });
    return links;
}

// 生成Trojan链接
async function generateTrojanLinksFromSource(list, user, workerDomain, disableNonTLS = false, customPath = '/', options = {}) {
    const links = [];
    const wsPath = customPath || '/';
    const password = user;  // Trojan使用UUID作为密码
    const transportValue = normalizeTransport(options.transport);
    const defaultHttpsPorts = [443];
    const defaultHttpPorts = (disableNonTLS || transportValue === 'xhttp') ? [] : [80];
    const xhttpMode = normalizeXhttpMode(options.xhttpMode);
    const xhttpPadding = normalizeXhttpPadding(options.xhttpPadding);

    list.forEach(item => {
        let nodeNameBase = item.isp ? item.isp.replace(/\s/g, '_') : (item.name || item.domain || item.ip);
        if (item.colo && item.colo.trim()) {
            nodeNameBase = `${nodeNameBase}-${item.colo.trim()}`;
        }
        const safeIP = formatLinkHost(item.ip);

        let portsToGenerate = [];

        if (item.port) {
            const port = item.port;
            if (CF_HTTPS_PORTS.includes(port)) {
                portsToGenerate.push({ port: port, tls: true });
            } else if (CF_HTTP_PORTS.includes(port)) {
                if (!disableNonTLS && transportValue !== 'xhttp') {
                    portsToGenerate.push({ port: port, tls: false });
                }
            } else {
                portsToGenerate.push({ port: port, tls: true });
            }
        } else {
            defaultHttpsPorts.forEach(port => {
                portsToGenerate.push({ port: port, tls: true });
            });
            defaultHttpPorts.forEach(port => {
                portsToGenerate.push({ port: port, tls: false });
            });
        }

        portsToGenerate.forEach(({ port, tls }) => {
            if (tls) {
                const wsNodeName = `${nodeNameBase}-${port}-Trojan-${transportValue.toUpperCase()}-TLS`;
                const wsParams = buildNodeParams({ tls: true, host: workerDomain, path: wsPath, transportValue, xhttpMode, xhttpPadding, includeEncryption: false });
                links.push(`trojan://${password}@${safeIP}:${port}?${wsParams.toString()}#${encodeURIComponent(wsNodeName)}`);
            } else {
                const wsNodeName = `${nodeNameBase}-${port}-Trojan-${transportValue.toUpperCase()}`;
                const wsParams = buildNodeParams({ tls: false, host: workerDomain, path: wsPath, transportValue, xhttpMode, xhttpPadding, includeEncryption: false });
                links.push(`trojan://${password}@${safeIP}:${port}?${wsParams.toString()}#${encodeURIComponent(wsNodeName)}`);
            }
        });
    });
    return links;
}

// 生成VMess链接 (已修复中文名导致1101报错的问题)
function generateVMessLinksFromSource(list, user, workerDomain, disableNonTLS = false, customPath = '/', options = {}) {
    const links = [];
    const wsPath = customPath || '/';
    const transportValue = normalizeTransport(options.transport);
    const defaultHttpsPorts = [443];
    const defaultHttpPorts = (disableNonTLS || transportValue === 'xhttp') ? [] : [80];
    const xhttpMode = normalizeXhttpMode(options.xhttpMode);
    const xhttpPadding = normalizeXhttpPadding(options.xhttpPadding);

    list.forEach(item => {
        let nodeNameBase = item.isp ? item.isp.replace(/\s/g, '_') : (item.name || item.domain || item.ip);
        if (item.colo && item.colo.trim()) {
            nodeNameBase = `${nodeNameBase}-${item.colo.trim()}`;
        }
        const safeIP = formatLinkHost(item.ip);

        let portsToGenerate = [];

        if (item.port) {
            const port = item.port;
            if (CF_HTTPS_PORTS.includes(port)) {
                portsToGenerate.push({ port: port, tls: true });
            } else if (CF_HTTP_PORTS.includes(port)) {
                if (!disableNonTLS && transportValue !== 'xhttp') {
                    portsToGenerate.push({ port: port, tls: false });
                }
            } else {
                portsToGenerate.push({ port: port, tls: true });
            }
        } else {
            defaultHttpsPorts.forEach(port => {
                portsToGenerate.push({ port: port, tls: true });
            });
            defaultHttpPorts.forEach(port => {
                portsToGenerate.push({ port: port, tls: false });
            });
        }

        portsToGenerate.forEach(({ port, tls }) => {
            const vmessConfig = {
                v: "2",
                ps: tls ? `${nodeNameBase}-${port}-VMess-${transportValue.toUpperCase()}-TLS` : `${nodeNameBase}-${port}-VMess-${transportValue.toUpperCase()}`,
                add: safeIP,
                port: port.toString(),
                id: user,
                aid: "0",
                scy: "auto",
                net: transportValue,
                type: "none",
                host: workerDomain,
                path: wsPath,
                tls: tls ? "tls" : "none"
            };
            if (tls) {
                vmessConfig.sni = workerDomain;
                vmessConfig.fp = "chrome";
                if (transportValue === 'xhttp') {
                    vmessConfig.alpn = XHTTP_DEFAULT_ALPN;
                }
            }
            applyTransportConfig(vmessConfig, transportValue, xhttpMode);
            if (transportValue === 'xhttp' && xhttpPadding) {
                vmessConfig.extra = { xPaddingBytes: xhttpPadding };
            }

            // 核心修复：处理中文编码，防止 btoa 报错
            const jsonStr = JSON.stringify(vmessConfig);
            const vmessBase64 = btoa(encodeURIComponent(jsonStr).replace(/%([0-9A-F]{2})/g,
                function toSolidBytes(match, p1) {
                    return String.fromCharCode('0x' + p1);
                }));

            links.push(`vmess://${vmessBase64}`);
        });
    });
    return links;
}

// 从GitHub IP生成链接（VLESS）
function generateLinksFromNewIPs(list, user, workerDomain, customPath = '/', options = {}) {
    const links = [];
    const wsPath = customPath || '/';
    const proto = 'vless';
    const transportValue = normalizeTransport(options.transport);
    const xhttpMode = normalizeXhttpMode(options.xhttpMode);
    const xhttpPadding = normalizeXhttpPadding(options.xhttpPadding);

    list.forEach(item => {
        const nodeName = item.name.replace(/\s/g, '_');
        const port = item.port;
        const safeIP = formatLinkHost(item.ip);

        if (CF_HTTPS_PORTS.includes(port)) {
            const wsNodeName = `${nodeName}-${port}-${transportValue.toUpperCase()}-TLS`;
            const params = buildNodeParams({ tls: true, host: workerDomain, path: wsPath, transportValue, xhttpMode, xhttpPadding });
            links.push(`${proto}://${user}@${safeIP}:${port}?${params.toString()}#${encodeURIComponent(wsNodeName)}`);
        } else if (CF_HTTP_PORTS.includes(port)) {
            if (transportValue === 'xhttp') return;
            const wsNodeName = `${nodeName}-${port}-${transportValue.toUpperCase()}`;
            const params = buildNodeParams({ tls: false, host: workerDomain, path: wsPath, transportValue, xhttpMode, xhttpPadding });
            links.push(`${proto}://${user}@${safeIP}:${port}?${params.toString()}#${encodeURIComponent(wsNodeName)}`);
        } else {
            const wsNodeName = `${nodeName}-${port}-${transportValue.toUpperCase()}-TLS`;
            const params = buildNodeParams({ tls: true, host: workerDomain, path: wsPath, transportValue, xhttpMode, xhttpPadding });
            links.push(`${proto}://${user}@${safeIP}:${port}?${params.toString()}#${encodeURIComponent(wsNodeName)}`);
        }
    });
    return links;
}

// 生成订阅内容
async function handleSubscriptionRequest(request, user, customDomain, piu, ipv4Enabled, ipv6Enabled, ispMobile, ispUnicom, ispTelecom, evEnabled, etEnabled, vmEnabled, disableNonTLS, customPath, customPreferredDomainsList = [], requestConfig = {}) {
    const url = new URL(request.url);
    const finalLinks = [];
    const workerDomain = url.hostname;  // workerDomain始终是请求的hostname
    let nodeDomain = customDomain || url.hostname;  // 用户输入的域名用于生成节点时的host/sni
    const target = url.searchParams.get('target') || 'base64';
    let wsPath = customPath || '/';
    const epdEnabled = requestConfig.epdEnabled !== false;
    const epiEnabled = requestConfig.epiEnabled !== false;
    const egiEnabled = requestConfig.egiEnabled !== false;
    const nativeEnabled = requestConfig.nativeEnabled !== false;
    const linkOptions = {
        transport: normalizeTransport(requestConfig.transport),
        xhttpMode: normalizeXhttpMode(requestConfig.xhttpMode),
        xhttpPadding: normalizeXhttpPadding(requestConfig.xhttpPadding)
    };
    let dynamicIPListCache = null;

    async function getDynamicIPList() {
        if (dynamicIPListCache === null) {
            dynamicIPListCache = await fetchDynamicIPs(ipv4Enabled, ipv6Enabled, ispMobile, ispUnicom, ispTelecom);
        }
        return dynamicIPListCache;
    }

    // 先尝试解析 piu 中的 Base64 订阅，提取正确的域名和路径
    let parsedSubscriptionNodes = null;
    if (piu && piu.toLowerCase().startsWith('https://') && egiEnabled) {
        try {
            const parsedNodes = await parseBase64Subscription(piu);
            if (parsedNodes && parsedNodes.length > 0) {
                parsedSubscriptionNodes = parsedNodes;
                // 从订阅中提取正确的 host 和 path
                const firstNode = parsedNodes[0];
                if (firstNode.host) {
                    nodeDomain = firstNode.host;  // 使用订阅中的 Argo 隧道域名
                    console.log(`从订阅中提取域名: ${nodeDomain}`);
                }
                if (firstNode.path && firstNode.path !== '/') {
                    wsPath = firstNode.path;  // 使用订阅中的正确路径
                    console.log(`从订阅中提取路径: ${wsPath}`);
                }
            }
        } catch (error) {
            console.error('预解析订阅失败:', error);
        }
    }

    async function addNodesFromList(list) {
        // 确保至少有一个协议被启用
        const hasProtocol = evEnabled || etEnabled || vmEnabled;
        const useVL = hasProtocol ? evEnabled : true;  // 如果没有选择任何协议，默认使用VLESS

        if (useVL) {
            finalLinks.push(...generateLinksFromSource(list, user, nodeDomain, disableNonTLS, wsPath, linkOptions));
        }
        if (etEnabled) {
            finalLinks.push(...await generateTrojanLinksFromSource(list, user, nodeDomain, disableNonTLS, wsPath, linkOptions));
        }
        if (vmEnabled) {
            finalLinks.push(...generateVMessLinksFromSource(list, user, nodeDomain, disableNonTLS, wsPath, linkOptions));
        }
    }

    // 原生地址
    if (nativeEnabled) {
        const nativeList = [{ ip: workerDomain, isp: '原生地址' }];
        await addNodesFromList(nativeList);
    }

    // 优选域名（内置 + 自定义）
    if (epdEnabled) {
        const allDomains = [...directDomains];
        // 合并用户自定义优选域名
        if (customPreferredDomainsList && customPreferredDomainsList.length > 0) {
            customPreferredDomainsList.forEach(d => {
                // 避免与内置域名重复
                if (!allDomains.some(existing => existing.domain === d)) {
                    allDomains.push({ name: `自定义-${d}`, domain: d });
                }
            });
        }
        const domainList = allDomains.map(d => ({ ip: d.domain, isp: d.name || d.domain }));
        await addNodesFromList(domainList);
    }

    // 优选IP
    if (epiEnabled) {
        try {
            const dynamicIPList = await getDynamicIPList();
            if (dynamicIPList.length > 0) {
                await addNodesFromList(dynamicIPList);
            }
        } catch (error) {
            console.error('获取动态IP失败:', error);
        }
    }

    // GitHub优选 / 优选API / Base64订阅
    if (egiEnabled) {
        try {
            // 检查是否是优选API URL（以https://开头）
            if (piu && piu.toLowerCase().startsWith('https://')) {
                // 首先尝试解析为 Base64 订阅（nodejs-argo 格式）
                const parsedNodes = parsedSubscriptionNodes || await parseBase64Subscription(piu);

                if (parsedNodes && parsedNodes.length > 0) {
                    // 成功解析为代理节点订阅，获取优选 IP 列表并重新生成节点
                    console.log(`成功解析 ${parsedNodes.length} 个节点，正在获取优选 IP...`);

                    // 获取优选 IP 列表
                    let optimizedIPs = [];

                    // 从 wetest 获取动态 IP
                    const wetestIPs = await getDynamicIPList();
                    if (wetestIPs.length > 0) {
                        optimizedIPs.push(...wetestIPs);
                    }

                    // 如果优选 IP 不足，添加默认优选域名
                    if (optimizedIPs.length < 5) {
                        const defaultDomains = [
                            { ip: 'ct.cloudflare.byoip.top', isp: 'CF优选1' },
                            { ip: 'cf.zhetengsha.eu.org', isp: 'CF优选2' },
                            { ip: 'cf.090227.xyz', isp: 'CF优选3' }
                        ];
                        optimizedIPs.push(...defaultDomains);
                    }

                    // 使用解析的节点模板和优选 IP 生成新节点
                    const newLinks = generateLinksFromParsedNodes(parsedNodes, optimizedIPs, user, linkOptions);
                    finalLinks.push(...newLinks);

                    console.log(`生成了 ${newLinks.length} 个优选节点`);
                } else {
                    // 不是 Base64 订阅，按原有逻辑处理优选 API
                    const 优选API的IP = await 请求优选API([piu]);
                    if (优选API的IP && 优选API的IP.length > 0) {
                        // 解析IP字符串格式：IP:端口#备注
                        const IP列表 = 优选API的IP.map(原始地址 => parseOptimizedAddress(原始地址)).filter(item => item !== null);

                        if (IP列表.length > 0) {
                            const hasProtocol = evEnabled || etEnabled || vmEnabled;
                            const useVL = hasProtocol ? evEnabled : true;

                            if (useVL) {
                                finalLinks.push(...generateLinksFromNewIPs(IP列表, user, nodeDomain, wsPath, linkOptions));
                            }
                        }
                    }
                }
            } else if (piu && piu.includes('\n')) {
                // 支持多行文本，包含混合格式（优选API URL + IP列表）
                const 完整优选列表 = await 整理成数组(piu);
                const 优选API = [], 优选IP = [], 其他节点 = [];

                for (const 元素 of 完整优选列表) {
                    if (元素.toLowerCase().startsWith('https://')) {
                        优选API.push(元素);
                    } else if (元素.toLowerCase().includes('://')) {
                        其他节点.push(元素);
                    } else {
                        优选IP.push(元素);
                    }
                }

                // 从优选API获取IP
                if (优选API.length > 0) {
                    const 优选API的IP = await 请求优选API(优选API);
                    优选IP.push(...优选API的IP);
                }

                // 解析所有IP并生成节点
                if (优选IP.length > 0) {
                    const IP列表 = 优选IP.map(原始地址 => parseOptimizedAddress(原始地址)).filter(item => item !== null);

                    if (IP列表.length > 0) {
                        const hasProtocol = evEnabled || etEnabled || vmEnabled;
                        const useVL = hasProtocol ? evEnabled : true;

                        if (useVL) {
                            finalLinks.push(...generateLinksFromNewIPs(IP列表, user, nodeDomain, wsPath, linkOptions));
                        }
                    }
                }
            } else {
                // 原有的GitHub优选逻辑（单URL）
                const newIPList = await fetchAndParseNewIPs(piu);
                if (newIPList.length > 0) {
                    const hasProtocol = evEnabled || etEnabled || vmEnabled;
                    const useVL = hasProtocol ? evEnabled : true;

                    if (useVL) {
                        finalLinks.push(...generateLinksFromNewIPs(newIPList, user, nodeDomain, wsPath, linkOptions));
                    }
                }
            }
        } catch (error) {
            console.error('获取优选IP失败:', error);
        }
    }

    if (finalLinks.length === 0) {
        const errorRemark = "所有节点获取失败";
        const errorLink = `vless://00000000-0000-0000-0000-000000000000@127.0.0.1:80?encryption=none&security=none&type=ws&host=error.com&path=%2F#${encodeURIComponent(errorRemark)}`;
        finalLinks.push(errorLink);
    }

    let subscriptionContent;
    let contentType = 'text/plain; charset=utf-8';

    switch (target.toLowerCase()) {
        case 'clash':
        case 'clashr':
            subscriptionContent = generateClashConfig(finalLinks);
            contentType = 'text/yaml; charset=utf-8';
            break;
        case 'surge':
        case 'surge2':
        case 'surge3':
        case 'surge4':
            subscriptionContent = generateSurgeConfig(finalLinks);
            break;
        case 'quantumult':
        case 'quanx':
            subscriptionContent = generateQuantumultConfig(finalLinks);
            break;
        default:
            subscriptionContent = btoa(finalLinks.join('\n'));
    }

    return new Response(subscriptionContent, {
        headers: {
            'Content-Type': contentType,
            'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
        },
    });
}

// 生成Clash配置（简化版，返回YAML格式）
function generateClashConfig(links) {
    let yaml = 'port: 7890\n';
    yaml += 'socks-port: 7891\n';
    yaml += 'allow-lan: false\n';
    yaml += 'mode: rule\n';
    yaml += 'log-level: info\n\n';
    yaml += 'proxies:\n';

    const proxyNames = [];
    links.forEach((link, index) => {
        const proxy = parseGeneratedProxyLink(link);
        if (!proxy) return;
        const name = proxy.name || `节点${index + 1}`;
        proxyNames.push(name);
        const tls = proxy.security === 'tls';
        const network = proxy.type === 'xhttp' ? 'xhttp' : 'ws';

        yaml += `  - name: ${yamlQuote(name)}\n`;
        yaml += `    type: ${proxy.protocol}\n`;
        yaml += `    server: ${yamlQuote(proxy.server)}\n`;
        yaml += `    port: ${proxy.port || 443}\n`;
        if (proxy.protocol === 'trojan') {
            yaml += `    password: ${yamlQuote(proxy.uuid)}\n`;
        } else {
            yaml += `    uuid: ${yamlQuote(proxy.uuid)}\n`;
            if (proxy.protocol === 'vmess') {
                yaml += `    alterId: ${proxy.aid || 0}\n`;
                yaml += `    cipher: auto\n`;
            }
        }
        yaml += `    tls: ${tls}\n`;
        if (tls && proxy.sni) {
            yaml += `    servername: ${yamlQuote(proxy.sni)}\n`;
        }
        if (tls && proxy.alpn) {
            const alpnList = String(proxy.alpn).split(',').map(item => item.trim()).filter(Boolean);
            if (alpnList.length > 0) {
                yaml += `    alpn: [${alpnList.map(item => yamlQuote(item)).join(', ')}]\n`;
            }
        }
        if (tls && proxy.fp) {
            yaml += `    client-fingerprint: ${yamlQuote(proxy.fp)}\n`;
        }
        yaml += `    network: ${network}\n`;
        if (network === 'xhttp') {
            yaml += `    xhttp-opts:\n`;
            yaml += `      path: ${yamlQuote(proxy.path)}\n`;
            yaml += `      host: ${yamlQuote(proxy.host)}\n`;
            yaml += `      mode: ${yamlQuote(proxy.mode)}\n`;
            if (proxy.xhttpPadding) {
                // 补全 Clash Meta/Mihomo 的 XHTTP 填充混淆配置
                yaml += `      x-padding-bytes: ${yamlQuote(proxy.xhttpPadding)}\n`;
            }
        } else {
            yaml += `    ws-opts:\n`;
            yaml += `      path: ${yamlQuote(proxy.path)}\n`;
            yaml += `      headers:\n`;
            yaml += `        Host: ${yamlQuote(proxy.host)}\n`;
        }
    });

    yaml += '\nproxy-groups:\n';
    yaml += '  - name: PROXY\n';
    yaml += '    type: select\n';
    yaml += `    proxies: [${proxyNames.map(n => yamlQuote(n)).join(', ')}]\n`;
    yaml += '\nrules:\n';
    yaml += '  - DOMAIN-SUFFIX,local,DIRECT\n';
    yaml += '  - IP-CIDR,127.0.0.0/8,DIRECT\n';
    yaml += '  - GEOIP,CN,DIRECT\n';
    yaml += '  - MATCH,PROXY\n';

    return yaml;
}

// 生成Surge配置
function generateSurgeConfig(links) {
    let config = '[Proxy]\n';
    const proxyNames = [];
    links.forEach((link, index) => {
        const proxy = parseGeneratedProxyLink(link);
        if (!proxy) return;
        const name = proxy.name || `节点${index + 1}`;
        proxyNames.push(name);
        const tls = proxy.security === 'tls';
        const credentialKey = proxy.protocol === 'trojan' ? 'password' : 'username';
        config += `${name} = ${proxy.protocol}, ${proxy.server}, ${proxy.port || 443}, ${credentialKey}=${proxy.uuid}, tls=${tls}, ws=${proxy.type === 'ws'}, ws-path=${proxy.path}, ws-headers=Host:${proxy.host}`;
        if (proxy.sni) config += `, sni=${proxy.sni}`;
        if (proxy.type === 'xhttp') config += `, xhttp-mode=${proxy.mode}`;
        config += '\n';
    });
    config += '\n[Proxy Group]\nPROXY = select, ' + proxyNames.join(', ') + '\n';
    return config;
}

// 生成Quantumult配置
function generateQuantumultConfig(links) {
    return btoa(links.join('\n'));
}

// 生成iOS 26风格的主页
function generateHomePage(scuValue) {
    const scu = scuValue || 'https://url.v1.mk/sub';
    return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
    <title>服务器优选工具</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            -webkit-tap-highlight-color: transparent;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Display', 'SF Pro Text', 'Helvetica Neue', Arial, sans-serif;
            background: linear-gradient(180deg, #f5f5f7 0%, #ffffff 50%, #fafafa 100%);
            color: #1d1d1f;
            min-height: 100vh;
            padding: env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left);
            overflow-x: hidden;
        }
        
        .container {
            max-width: 600px;
            margin: 0 auto;
            padding: 20px;
        }
        
        .header {
            text-align: center;
            padding: 48px 20px 32px;
        }
        
        .header h1 {
            font-size: 40px;
            font-weight: 700;
            letter-spacing: -0.3px;
            color: #1d1d1f;
            margin-bottom: 8px;
            line-height: 1.1;
        }
        
        .header p {
            font-size: 17px;
            color: #86868b;
            font-weight: 400;
            line-height: 1.5;
        }
        
        .card {
            background: rgba(255, 255, 255, 0.75);
            backdrop-filter: blur(30px) saturate(200%);
            -webkit-backdrop-filter: blur(30px) saturate(200%);
            border-radius: 24px;
            padding: 28px;
            margin-bottom: 20px;
            box-shadow: 0 4px 24px rgba(0, 0, 0, 0.06), 0 1px 3px rgba(0, 0, 0, 0.05);
            border: 0.5px solid rgba(0, 0, 0, 0.06);
            will-change: transform;
        }
        
        .form-group {
            margin-bottom: 24px;
        }
        
        .form-group:last-child {
            margin-bottom: 0;
        }
        
        .form-group label {
            display: block;
            font-size: 13px;
            font-weight: 600;
            color: #86868b;
            margin-bottom: 8px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        
        .form-group input,
        .form-group textarea {
            width: 100%;
            padding: 14px 16px;
            font-size: 17px;
            font-weight: 400;
            color: #1d1d1f;
            background: rgba(142, 142, 147, 0.12);
            border: 2px solid transparent;
            border-radius: 12px;
            outline: none;
            transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
            -webkit-appearance: none;
        }
        
        .form-group input:focus,
        .form-group textarea:focus {
            background: rgba(142, 142, 147, 0.16);
            border-color: #007AFF;
            transform: scale(1.005);
        }
        
        .form-group input::placeholder,
        .form-group textarea::placeholder {
            color: #86868b;
        }
        
        .form-group small {
            display: block;
            margin-top: 8px;
            color: #86868b;
            font-size: 13px;
            line-height: 1.4;
        }
        
        .list-item {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 16px 0;
            min-height: 52px;
            cursor: pointer;
            border-bottom: 0.5px solid rgba(0, 0, 0, 0.08);
            transition: background-color 0.15s ease;
        }
        
        .list-item:last-child {
            border-bottom: none;
        }
        
        .list-item:active {
            background-color: rgba(142, 142, 147, 0.08);
            margin: 0 -28px;
            padding-left: 28px;
            padding-right: 28px;
        }
        
        .list-item-label {
            font-size: 17px;
            font-weight: 400;
            color: #1d1d1f;
            flex: 1;
        }
        
        .list-item-description {
            font-size: 13px;
            color: #86868b;
            margin-top: 4px;
            line-height: 1.4;
        }
        
        .switch {
            position: relative;
            width: 51px;
            height: 31px;
            background: rgba(142, 142, 147, 0.3);
            border-radius: 16px;
            transition: background 0.3s cubic-bezier(0.4, 0, 0.2, 1);
            cursor: pointer;
            flex-shrink: 0;
        }
        
        .switch.active {
            background: #34C759;
        }
        
        .switch::after {
            content: '';
            position: absolute;
            top: 2px;
            left: 2px;
            width: 27px;
            height: 27px;
            background: #ffffff;
            border-radius: 50%;
            transition: transform 0.3s cubic-bezier(0.4, 0, 0.2, 1);
            box-shadow: 0 2px 6px rgba(0, 0, 0, 0.15), 0 1px 2px rgba(0, 0, 0, 0.1);
        }
        
        .switch.active::after {
            transform: translateX(20px);
        }
        
        .btn {
            width: 100%;
            padding: 16px;
            font-size: 17px;
            font-weight: 600;
            color: #ffffff;
            background: #007AFF;
            border: none;
            border-radius: 14px;
            cursor: pointer;
            transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
            margin-top: 8px;
            -webkit-appearance: none;
            box-shadow: 0 4px 12px rgba(0, 122, 255, 0.25);
            will-change: transform;
        }
        
        .btn:hover {
            background: #0051D5;
            box-shadow: 0 6px 16px rgba(0, 122, 255, 0.3);
        }
        
        .btn:active {
            transform: scale(0.97);
            box-shadow: 0 2px 8px rgba(0, 122, 255, 0.2);
        }
        
        .btn:disabled {
            opacity: 0.5;
            cursor: not-allowed;
            transform: none;
        }
        
        .btn-secondary {
            background: rgba(142, 142, 147, 0.12);
            color: #007AFF;
            box-shadow: none;
        }
        
        .btn-secondary:hover {
            background: rgba(142, 142, 147, 0.16);
        }
        
        .btn-secondary:active {
            background: rgba(142, 142, 147, 0.2);
        }
        
        .result {
            margin-top: 20px;
            padding: 16px;
            background: rgba(142, 142, 147, 0.12);
            border-radius: 12px;
            font-size: 15px;
            color: #1d1d1f;
            word-break: break-all;
            display: none;
            line-height: 1.5;
        }
        
        .result.show {
            display: block;
        }
        
        .result-card {
            padding: 16px;
            background: rgba(255, 255, 255, 0.9);
            backdrop-filter: blur(20px);
            -webkit-backdrop-filter: blur(20px);
            border-radius: 12px;
            margin-bottom: 12px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.06);
            border: 0.5px solid rgba(0, 0, 0, 0.06);
        }
        
        .result-url {
            margin-top: 12px;
            padding: 12px;
            background: rgba(0, 122, 255, 0.1);
            border-radius: 10px;
            font-size: 13px;
            color: #007aff;
            word-break: break-all;
            line-height: 1.5;
        }
        
        .copy-btn {
            margin-top: 8px;
            padding: 10px 16px;
            font-size: 15px;
            background: rgba(0, 122, 255, 0.1);
            color: #007aff;
            border: none;
            border-radius: 10px;
            cursor: pointer;
            transition: all 0.2s ease;
        }
        
        .copy-btn:active {
            background: rgba(0, 122, 255, 0.2);
            transform: scale(0.98);
        }
        
        .client-btn {
            padding: 12px 16px;
            font-size: 14px;
            font-weight: 500;
            color: #007AFF;
            background: rgba(0, 122, 255, 0.1);
            border: 1px solid rgba(0, 122, 255, 0.2);
            border-radius: 12px;
            cursor: pointer;
            transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
            -webkit-appearance: none;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            min-width: 0;
        }
        
        .client-btn:active {
            transform: scale(0.97);
            background: rgba(0, 122, 255, 0.2);
            border-color: rgba(0, 122, 255, 0.3);
        }
        
        .checkbox-label {
            display: flex;
            align-items: center;
            cursor: pointer;
            font-size: 17px;
            font-weight: 400;
            user-select: none;
            -webkit-user-select: none;
            position: relative;
            z-index: 1;
            padding: 8px 0;
        }
        
        .checkbox-label input[type="checkbox"] {
            margin-right: 12px;
            width: 22px;
            height: 22px;
            cursor: pointer;
            flex-shrink: 0;
            position: relative;
            z-index: 2;
            -webkit-appearance: checkbox;
            appearance: checkbox;
        }
        
        .checkbox-label input[type="radio"] {
            margin-right: 12px;
            width: 22px;
            height: 22px;
            cursor: pointer;
            flex-shrink: 0;
            position: relative;
            z-index: 2;
        }
        
        .checkbox-label span {
            cursor: pointer;
            position: relative;
            z-index: 1;
        }

        .transport-selector {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 12px;
            margin-top: 8px;
        }

        .transport-option {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 10px;
            padding: 12px 14px;
            border: 1.5px solid rgba(142, 142, 147, 0.25);
            border-radius: 14px;
            background: rgba(142, 142, 147, 0.10);
            color: #1d1d1f;
            font-size: 15px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s ease;
            -webkit-appearance: none;
        }

        .transport-option::before {
            content: '';
            width: 18px;
            height: 18px;
            border-radius: 50%;
            border: 2px solid rgba(142, 142, 147, 0.45);
            background: #ffffff;
            box-sizing: border-box;
        }

        .transport-option.active {
            border-color: #34C759;
            background: rgba(52, 199, 89, 0.12);
            color: #1d1d1f;
        }

        .transport-option.active::before {
            border: 6px solid #34C759;
        }
        
        @media (max-width: 480px) {
            .client-btn {
                font-size: 12px;
                padding: 10px 12px;
            }
            
            .header h1 {
                font-size: 34px;
            }
        }
        
        .footer {
            text-align: center;
            padding: 32px 20px;
            color: #86868b;
            font-size: 13px;
        }
        
        .footer a {
            color: #007AFF;
            text-decoration: none;
            font-weight: 500;
            transition: opacity 0.2s ease;
        }
        
        .footer a:active {
            opacity: 0.6;
        }
        
        @media (prefers-color-scheme: dark) {
            body {
                background: linear-gradient(180deg, #000000 0%, #1c1c1e 50%, #2c2c2e 100%);
                color: #f5f5f7;
            }
            
            .card {
                background: rgba(28, 28, 30, 0.75);
                border: 0.5px solid rgba(255, 255, 255, 0.12);
                box-shadow: 0 4px 24px rgba(0, 0, 0, 0.3), 0 1px 3px rgba(0, 0, 0, 0.2);
            }
            
            .form-group input,
            .form-group textarea {
                background: rgba(142, 142, 147, 0.2);
                color: #f5f5f7;
            }
            
            .form-group input:focus,
            .form-group textarea:focus {
                background: rgba(142, 142, 147, 0.25);
                border-color: #5ac8fa;
            }
            
            .list-item {
                border-bottom-color: rgba(255, 255, 255, 0.1);
            }
            
            .list-item:active {
                background-color: rgba(255, 255, 255, 0.08);
            }
            
            .list-item-label {
                color: #f5f5f7;
            }
            
            .switch {
                background: rgba(142, 142, 147, 0.4);
            }
            
            .switch.active {
                background: #30d158;
            }
            
            .switch::after {
                background: #ffffff;
            }
            
            .result {
                background: rgba(142, 142, 147, 0.2);
                color: #f5f5f7;
            }
            
            .result-card {
                background: rgba(28, 28, 30, 0.9);
                border-color: rgba(255, 255, 255, 0.1);
            }
            
            .checkbox-label span {
                color: #f5f5f7;
            }

            .transport-option {
                background: rgba(142, 142, 147, 0.18);
                border-color: rgba(255, 255, 255, 0.16);
                color: #f5f5f7;
            }

            .transport-option::before {
                background: #1c1c1e;
                border-color: rgba(255, 255, 255, 0.35);
            }

            .transport-option.active {
                background: rgba(48, 209, 88, 0.18);
                border-color: #30d158;
                color: #f5f5f7;
            }

            .transport-option.active::before {
                border-color: #30d158;
            }
            
            .client-btn {
                background: rgba(0, 122, 255, 0.15) !important;
                border-color: rgba(0, 122, 255, 0.3) !important;
                color: #5ac8fa !important;
            }
            
            .footer a {
                color: #5ac8fa !important;
            }
            
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>服务器优选工具</h1>
            <p>智能优选 • 一键生成</p>
        </div>
        
        <!-- 使用说明卡片 -->
        <div class="card" style="margin-bottom: 16px; background: linear-gradient(135deg, rgba(48, 209, 88, 0.1) 0%, rgba(0, 122, 255, 0.1) 100%);">
            <div style="font-size: 16px; font-weight: 600; margin-bottom: 12px; color: #30d158;">📘 使用说明</div>
            <div style="font-size: 14px; line-height: 1.8; color: #5f6368;">
                <div style="margin-bottom: 8px;">
                    <strong style="color: #1d1d1f;">基础配置：</strong><br>
                    • <strong>域名</strong> - 填写您的 Argo 隧道域名<br>
                    • <strong>UUID</strong> - 需与您的代理服务配置一致
                </div>
                <div style="margin-bottom: 8px;">
                    <strong style="color: #1d1d1f;">🚀 订阅整合（推荐）：</strong><br>
                    • 在「GitHub优选URL」中直接填入 <span style="color: #30d158;">nodejs-argo / edgetunnel</span> 的订阅地址<br>
                    • 系统将自动解析订阅，提取隧道配置，生成大量优选节点
                </div>
                <div>
                    <strong style="color: #1d1d1f;">⚠️ 注意事项：</strong><br>
                    • 如果您的隧道仅支持 TLS，请开启「仅TLS节点」选项<br>
                    • 优选域名效果通常优于优选IP，建议同时启用
                </div>
            </div>
        </div>
        
        <div class="card">
            <div class="form-group">
                <label>域名</label>
                <input type="text" id="domain" placeholder="请输入您的域名">
            </div>
            
            <div class="form-group">
                <label>UUID/Password</label>
                <input type="text" id="uuid" placeholder="请输入UUID或Password">
            </div>
            
            <div class="form-group">
                <label>传输路径（可选）</label>
                <input type="text" id="customPath" placeholder="留空则使用默认路径 /" value="/">
                <small style="display: block; margin-top: 6px; color: #86868b; font-size: 13px;">自定义传输路径（WS / XHTTP 通用），例如：/v2ray 或 /</small>
            </div>
            
            <div class="list-item" onclick="toggleSwitch('switchDomain')">
                <div>
                    <div class="list-item-label">启用优选域名</div>
                </div>
                <div class="switch active" id="switchDomain"></div>
            </div>
            
            <div class="form-group" id="customDomainGroup" style="margin-top: 12px;">
                <label>自定义优选域名（可选）</label>
                <textarea id="customDomains" rows="3" placeholder="每行一个域名，例如：&#10;my.domain1.com&#10;my.domain2.com" style="font-size: 15px; resize: vertical;"></textarea>
                <small>添加您自己的优选域名，将与内置域名一起生成节点。每行填写一个域名。</small>
            </div>
            
            <div class="list-item" onclick="toggleSwitch('switchIP')">
                <div>
                    <div class="list-item-label">启用优选IP</div>
                </div>
                <div class="switch active" id="switchIP"></div>
            </div>
            
            <div class="list-item" onclick="toggleSwitch('switchGitHub')">
                <div>
                    <div class="list-item-label">启用GitHub优选</div>
                </div>
                <div class="switch active" id="switchGitHub"></div>
            </div>
            
            <div class="form-group" id="githubUrlGroup" style="margin-top: 12px;">
                <label>GitHub优选URL / 订阅地址（可选）</label>
                <input type="text" id="githubUrl" placeholder="留空则使用默认地址，或填入订阅URL" style="font-size: 15px;">
                <small style="display: block; margin-top: 6px; color: #86868b; font-size: 13px;">
                    支持以下格式：<br>
                    • 优选IP列表URL（TXT格式）<br>
                    • nodejs-argo / edgetunnel 等项目的订阅地址<br>
                    <span style="color: #30d158;">💡 填入订阅地址后，将自动提取隧道信息并生成优选节点</span>
                </small>
            </div>
            
            <div class="form-group" style="margin-top: 24px;">
                <label>协议选择</label>
                <div style="margin-top: 8px;">
                    <div class="list-item" onclick="toggleSwitch('switchVL')">
                        <div>
                            <div class="list-item-label">VLESS (vl)</div>
                        </div>
                        <div class="switch active" id="switchVL"></div>
                    </div>
                    <div class="list-item" onclick="toggleSwitch('switchTJ')">
                        <div>
                            <div class="list-item-label">Trojan (tj)</div>
                        </div>
                        <div class="switch" id="switchTJ"></div>
                    </div>
                    <div class="list-item" onclick="toggleSwitch('switchVM')">
                        <div>
                            <div class="list-item-label">VMess (vm)</div>
                        </div>
                        <div class="switch" id="switchVM"></div>
                    </div>
                </div>
            </div>
            
            <div class="form-group" style="margin-top: 24px;">
                <label>传输协议</label>
                <div class="transport-selector" role="radiogroup" aria-label="传输协议">
                    <button type="button" class="transport-option active" id="transportWS" role="radio" aria-checked="true" onclick="selectTransport('ws')">WebSocket (WS)</button>
                    <button type="button" class="transport-option" id="transportXHTTP" role="radio" aria-checked="false" onclick="selectTransport('xhttp')">XHTTP</button>
                </div>
                <small>XHTTP 需要 VPS 端 Xray-core 也配置为 XHTTP 传输</small>
                <div style="margin-top: 12px;">
                    <label for="xhttpMode" style="font-size: 14px;">XHTTP mode</label>
                    <select id="xhttpMode" onchange="selectedXhttpMode=this.value" style="width: 100%; margin-top: 6px; padding: 10px; border-radius: 10px; border: 1px solid #d1d1d6; background: rgba(255,255,255,0.85);">
                        <option value="auto" selected>auto（默认）</option>
                        <option value="packet-up">packet-up（CDN兼容优先）</option>
                        <option value="stream-up">stream-up</option>
                        <option value="stream-one">stream-one</option>
                    </select>
                    <small style="display: block; margin-top: 6px;">XHTTP 不通时可优先尝试 packet-up；WS 模式会忽略此选项。</small>
                </div>
            </div>
            
            <div class="form-group" style="margin-top: 24px;">
                <label>客户端选择</label>
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; margin-top: 8px;">
                    <button type="button" class="client-btn" onclick="generateClientLink('clash', 'CLASH')">CLASH</button>
                    <button type="button" class="client-btn" onclick="generateClientLink('clash', 'STASH')">STASH</button>
                    <button type="button" class="client-btn" onclick="generateClientLink('surge', 'SURGE')">SURGE</button>
                    <button type="button" class="client-btn" onclick="generateClientLink('sing-box', 'SING-BOX')">SING-BOX</button>
                    <button type="button" class="client-btn" onclick="generateClientLink('loon', 'LOON')">LOON</button>
                    <button type="button" class="client-btn" onclick="generateClientLink('quanx', 'QUANTUMULT X')" style="font-size: 13px;">QUANTUMULT X</button>
                    <button type="button" class="client-btn" onclick="generateClientLink('v2ray', 'V2RAY')">V2RAY</button>
                    <button type="button" class="client-btn" onclick="generateClientLink('v2ray', 'V2RAYNG')">V2RAYNG</button>
                    <button type="button" class="client-btn" onclick="generateClientLink('v2ray', 'NEKORAY')">NEKORAY</button>
                    <button type="button" class="client-btn" onclick="generateClientLink('v2ray', 'Shadowrocket')" style="font-size: 13px;">Shadowrocket</button>
                </div>
                <div class="result-url" id="clientSubscriptionUrl" style="display: none; margin-top: 12px; padding: 12px; background: rgba(0, 122, 255, 0.1); border-radius: 8px; font-size: 13px; color: #007aff; word-break: break-all;"></div>
            </div>
            
            <div class="form-group">
                <label>IP版本选择</label>
                <div style="display: flex; gap: 16px; margin-top: 8px;">
                    <label class="checkbox-label">
                        <input type="checkbox" id="ipv4Enabled" checked>
                        <span>IPv4</span>
                    </label>
                    <label class="checkbox-label">
                        <input type="checkbox" id="ipv6Enabled" checked>
                        <span>IPv6</span>
                    </label>
                </div>
            </div>
            
            <div class="form-group">
                <label>运营商选择</label>
                <div style="display: flex; gap: 16px; flex-wrap: wrap; margin-top: 8px;">
                    <label class="checkbox-label">
                        <input type="checkbox" id="ispMobile" checked>
                        <span>移动</span>
                    </label>
                    <label class="checkbox-label">
                        <input type="checkbox" id="ispUnicom" checked>
                        <span>联通</span>
                    </label>
                    <label class="checkbox-label">
                        <input type="checkbox" id="ispTelecom" checked>
                        <span>电信</span>
                    </label>
                </div>
            </div>
            
            <div class="list-item" onclick="toggleSwitch('switchTLS')" style="margin-top: 8px;">
                <div>
                    <div class="list-item-label">仅TLS节点</div>
                    <div class="list-item-description">启用后只生成带TLS的节点，不生成非TLS节点（如80端口）</div>
                </div>
                <div class="switch active" id="switchTLS"></div>
            </div>
        </div>
        
        <div class="footer">
            <p>简化版优选工具 • 仅用于节点生成</p>
            <div style="margin-top: 20px; display: flex; justify-content: center; gap: 24px; flex-wrap: wrap;">
                <a href="https://github.com/byJoey/yx-auto" target="_blank" style="color: #007aff; text-decoration: none; font-size: 15px; font-weight: 500;">GitHub 项目</a>
                <a href="https://www.youtube.com/@joeyblog" target="_blank" style="color: #007aff; text-decoration: none; font-size: 15px; font-weight: 500;">YouTube @joeyblog</a>
            </div>
        </div>
    </div>
    
    <script>
        let switches = {
            switchDomain: true,
            switchIP: true,
            switchGitHub: true,
            switchVL: true,
            switchTJ: false,
            switchVM: false,
            switchTLS: true
        };
        
        let selectedTransport = 'ws';
        let selectedXhttpMode = 'auto';
        
        function toggleSwitch(id) {
            const switchEl = document.getElementById(id);
            switches[id] = !switches[id];
            switchEl.classList.toggle('active');
        }

        function selectTransport(type) {
            selectedTransport = type === 'xhttp' ? 'xhttp' : 'ws';
            const wsButton = document.getElementById('transportWS');
            const xhttpButton = document.getElementById('transportXHTTP');
            wsButton.classList.toggle('active', selectedTransport === 'ws');
            xhttpButton.classList.toggle('active', selectedTransport === 'xhttp');
            wsButton.setAttribute('aria-checked', selectedTransport === 'ws' ? 'true' : 'false');
            xhttpButton.setAttribute('aria-checked', selectedTransport === 'xhttp' ? 'true' : 'false');
        }
        
        
        // 订阅转换地址（从服务器注入）
        const SUB_CONVERTER_URL = "${scu}";
        
        function tryOpenApp(schemeUrl, fallbackCallback, timeout) {
            timeout = timeout || 2500;
            let appOpened = false;
            let callbackExecuted = false;
            const startTime = Date.now();
            
            const blurHandler = () => {
                const elapsed = Date.now() - startTime;
                if (elapsed < 3000 && !callbackExecuted) {
                    appOpened = true;
                }
            };
            
            window.addEventListener('blur', blurHandler);
            
            const hiddenHandler = () => {
                const elapsed = Date.now() - startTime;
                if (elapsed < 3000 && !callbackExecuted) {
                    appOpened = true;
                }
            };
            
            document.addEventListener('visibilitychange', hiddenHandler);
            
            const iframe = document.createElement('iframe');
            iframe.style.display = 'none';
            iframe.style.width = '1px';
            iframe.style.height = '1px';
            iframe.src = schemeUrl;
            document.body.appendChild(iframe);
            
            setTimeout(() => {
                if (iframe.parentNode) iframe.parentNode.removeChild(iframe);
                window.removeEventListener('blur', blurHandler);
                document.removeEventListener('visibilitychange', hiddenHandler);
                
                if (!callbackExecuted) {
                    callbackExecuted = true;
                    if (!appOpened && fallbackCallback) {
                        fallbackCallback();
                    }
                }
            }, timeout);
        }
        
        function generateClientLink(clientType, clientName) {
            const domain = document.getElementById('domain').value.trim();
            const uuid = document.getElementById('uuid').value.trim();
            const customPath = document.getElementById('customPath').value.trim() || '/';
            
            if (!domain || !uuid) {
                alert('请先填写域名和UUID/Password');
                return;
            }
            
            // 检查至少选择一个协议
            if (!switches.switchVL && !switches.switchTJ && !switches.switchVM) {
                alert('请至少选择一个协议（VLESS、Trojan或VMess）');
                return;
            }
            
            const ipv4Enabled = document.getElementById('ipv4Enabled').checked;
            const ipv6Enabled = document.getElementById('ipv6Enabled').checked;
            const ispMobile = document.getElementById('ispMobile').checked;
            const ispUnicom = document.getElementById('ispUnicom').checked;
            const ispTelecom = document.getElementById('ispTelecom').checked;
            
            const githubUrl = document.getElementById('githubUrl').value.trim();
            const customDomains = document.getElementById('customDomains').value.trim();
            
            const currentUrl = new URL(window.location.href);
            const baseUrl = currentUrl.origin;
            let subscriptionUrl = \`\${baseUrl}/\${uuid}/sub?domain=\${encodeURIComponent(domain)}&epd=\${switches.switchDomain ? 'yes' : 'no'}&epi=\${switches.switchIP ? 'yes' : 'no'}&egi=\${switches.switchGitHub ? 'yes' : 'no'}\`;
            
            // 添加GitHub优选URL
            if (githubUrl) {
                subscriptionUrl += \`&piu=\${encodeURIComponent(githubUrl)}\`;
            }
            
            // 添加自定义优选域名
            if (customDomains) {
                subscriptionUrl += \`&cpd=\${encodeURIComponent(customDomains)}\`;
            }
            
            // 添加协议选择
            if (switches.switchVL) subscriptionUrl += '&ev=yes';
            if (switches.switchTJ) subscriptionUrl += '&et=yes';
            if (switches.switchVM) subscriptionUrl += '&mess=yes';
            
            if (!ipv4Enabled) subscriptionUrl += '&ipv4=no';
            if (!ipv6Enabled) subscriptionUrl += '&ipv6=no';
            if (!ispMobile) subscriptionUrl += '&ispMobile=no';
            if (!ispUnicom) subscriptionUrl += '&ispUnicom=no';
            if (!ispTelecom) subscriptionUrl += '&ispTelecom=no';
            
            // 添加TLS控制
            if (switches.switchTLS) subscriptionUrl += '&dkby=yes';
            
            // 添加传输协议
            if (selectedTransport === 'xhttp') {
                subscriptionUrl += '&tp=xhttp';
                subscriptionUrl += \`&xhm=\${encodeURIComponent(selectedXhttpMode)}\`;
            }
            
            // 添加自定义路径
            if (customPath && customPath !== '/') {
                subscriptionUrl += \`&path=\${encodeURIComponent(customPath)}\`;
            }
            
            let finalUrl = subscriptionUrl;
            let schemeUrl = '';
            let displayName = clientName || '';
            
            if (clientType === 'v2ray') {
                finalUrl = subscriptionUrl;
                const urlElement = document.getElementById('clientSubscriptionUrl');
                urlElement.textContent = finalUrl;
                urlElement.style.display = 'block';
                
                if (clientName === 'V2RAY') {
                    navigator.clipboard.writeText(finalUrl).then(() => {
                        alert(displayName + ' 订阅链接已复制');
                    });
                }
            }
        }
    </script>
</body>
</html>`;
}

function generateHomePageV2(scuValue) {
    const scu = scuValue || 'https://url.v1.mk/sub';
    return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
    <title>服务器优选订阅生成器</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@400;500;700;800;900&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-warm: #f5f5f7;
            --card-bg: rgba(255, 255, 255, 0.45);
            --text-primary: #1d1d1f;
            --text-secondary: #515154;
            --text-tertiary: #86868b;
            --border-light: rgba(255, 255, 255, 0.85);
            --border-focus: rgba(99, 102, 241, 0.25);
            --prism-indigo: #6366f1;
            --prism-indigo-hover: #4f46e5;
            --prism-indigo-bg: rgba(99, 102, 241, 0.08);
            --glow-1: rgba(147, 197, 253, 0.35); /* 晴空蓝 */
            --glow-2: rgba(196, 181, 253, 0.35); /* 淡紫 */
            --glow-3: rgba(167, 243, 208, 0.3);  /* 薄荷绿 */
            --glow-4: rgba(253, 230, 138, 0.25); /* 晨曦金 */
            --font-sans: 'Outfit', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            --radius-card: 24px;
            --radius-inner: 16px;
            --shadow-soft: 0 4px 20px rgba(0,0,0,0.01), 0 20px 50px rgba(0,0,0,0.03), inset 0 1px 1px rgba(255,255,255,0.9);
            --shadow-button: 0 2px 4px rgba(0,0,0,0.01), inset 0 1px 0 rgba(255,255,255,0.8);
        }

        body {
            margin: 0;
            padding: 40px 0;
            font-family: var(--font-sans);
            background: var(--bg-warm);
            color: var(--text-primary);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            position: relative;
            overflow-x: hidden;
            -webkit-font-smoothing: antialiased;
            box-sizing: border-box;
        }

        /* 极光棱镜背景 */
        .prism-bg {
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            z-index: 0;
            pointer-events: none;
            overflow: hidden;
        }
        .glow-orb {
            position: absolute;
            border-radius: 50%;
            filter: blur(120px);
            opacity: 0.85;
            animation: rotateGlow 25s infinite alternate ease-in-out;
        }
        .orb-1 {
            width: 60vw;
            height: 60vw;
            background: var(--glow-1);
            top: -10%;
            left: -10%;
            animation-duration: 30s;
        }
        .orb-2 {
            width: 50vw;
            height: 50vw;
            background: var(--glow-2);
            bottom: -10%;
            right: -10%;
            animation-duration: 25s;
        }
        .orb-3 {
            width: 55vw;
            height: 55vw;
            background: var(--glow-3);
            top: 30%;
            left: 20%;
            animation-duration: 35s;
        }
        .orb-4 {
            width: 40vw;
            height: 40vw;
            background: var(--glow-4);
            bottom: 20%;
            left: -5%;
            animation-duration: 20s;
        }
        
        /* 微噪音叠加 */
        .noise-overlay {
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            z-index: 1;
            pointer-events: none;
            opacity: 0.018;
            background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 200 200' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='noiseFilter'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.65' numOctaves='3' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23noiseFilter)'/%3E%3C/svg%3E");
        }

        @keyframes rotateGlow {
            0% { transform: translate(0, 0) scale(1) rotate(0deg); }
            50% { transform: translate(4%, 8%) scale(1.08) rotate(180deg); }
            100% { transform: translate(-4%, -4%) scale(0.96) rotate(360deg); }
        }

        /* 磨砂玻璃卡片容器 */
        .app-container {
            position: relative;
            z-index: 2;
            width: 100%;
            max-width: 620px;
            margin: 40px 20px;
            padding: 40px;
            background: var(--card-bg);
            backdrop-filter: blur(40px) saturate(210%);
            -webkit-backdrop-filter: blur(40px) saturate(210%);
            border: 1px solid var(--border-light);
            border-radius: var(--radius-card);
            box-shadow: var(--shadow-soft);
            box-sizing: border-box;
            animation: fadeInUp 0.8s cubic-bezier(0.16, 1, 0.3, 1) both;
        }

        @keyframes fadeInUp {
            from {
                opacity: 0;
                transform: translateY(30px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        /* 头部排版 */
        .header {
            text-align: center;
            margin-bottom: 36px;
        }
        .header h1 {
            font-size: 2.1rem;
            font-weight: 900;
            letter-spacing: -0.04em;
            margin: 0 0 8px 0;
            background: linear-gradient(135deg, #1d1d1f 30%, #4b5563 90%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .header p {
            font-size: 0.9rem;
            color: var(--text-tertiary);
            margin: 0;
            font-weight: 500;
            letter-spacing: -0.01em;
        }

        /* 分区卡片样式 */
        .card-section {
            margin-bottom: 28px;
        }
        .section-title {
            font-size: 0.8rem;
            font-weight: 800;
            color: var(--text-tertiary);
            text-transform: uppercase;
            letter-spacing: 0.08em;
            margin: 0 0 16px 0;
            border-bottom: 1px solid rgba(0,0,0,0.03);
            padding-bottom: 8px;
        }

        /* 表单控件与输入框 */
        .field-group {
            margin-bottom: 20px;
        }
        .field-label {
            display: block;
            font-size: 0.8rem;
            font-weight: 700;
            color: var(--text-secondary);
            margin-bottom: 8px;
            letter-spacing: 0.02em;
        }
        .input-control {
            width: 100%;
            padding: 13px 16px;
            font-size: 0.95rem;
            font-family: inherit;
            color: var(--text-primary);
            background: rgba(255, 255, 255, 0.55);
            border: 1px solid rgba(0, 0, 0, 0.08);
            border-radius: var(--radius-inner);
            box-sizing: border-box;
            transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);
            box-shadow: inset 0 1px 2px rgba(0,0,0,0.01);
        }
        .input-control:focus {
            outline: none;
            background: #ffffff;
            border-color: var(--prism-indigo);
            box-shadow: 0 0 0 4px var(--border-focus), inset 0 1px 1px rgba(255,255,255,0.8);
        }
        textarea.input-control {
            resize: none;
        }

        /* 协议网格选择器 */
        .protocol-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 12px;
            margin-bottom: 20px;
        }
        .protocol-card {
            padding: 14px;
            background: rgba(255, 255, 255, 0.5);
            border: 1px solid rgba(0, 0, 0, 0.06);
            border-radius: var(--radius-inner);
            text-align: center;
            cursor: pointer;
            transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);
            user-select: none;
            box-shadow: var(--shadow-button);
        }
        .protocol-card:hover {
            background: rgba(255, 255, 255, 0.85);
            transform: translateY(-2px);
        }
        .protocol-card.active {
            background: #ffffff;
            border-color: var(--prism-indigo);
            box-shadow: 0 0 0 3px var(--border-focus), 0 4px 12px rgba(99, 102, 241, 0.08);
        }
        .protocol-card .title {
            font-size: 0.9rem;
            font-weight: 800;
            color: var(--text-primary);
        }
        .protocol-card .status-indicator {
            width: 5px;
            height: 5px;
            border-radius: 50%;
            background: #cbd5e1;
            margin: 6px auto 0 auto;
            transition: all 0.3s ease;
        }
        .protocol-card.active .status-indicator {
            background: var(--prism-indigo);
            box-shadow: 0 0 6px var(--prism-indigo);
        }

        /* 传输层药丸双选 */
        .transport-pill-group {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            background: rgba(0, 0, 0, 0.03);
            border-radius: 12px;
            padding: 3px;
            gap: 2px;
            margin-bottom: 20px;
        }
        .transport-pill {
            padding: 10px;
            text-align: center;
            font-size: 0.85rem;
            font-weight: 700;
            color: var(--text-secondary);
            cursor: pointer;
            border-radius: 9px;
            transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);
            user-select: none;
        }
        .transport-pill.active {
            background: #ffffff;
            color: var(--text-primary);
            box-shadow: 0 2px 6px rgba(0, 0, 0, 0.03);
        }

        /* 自定义下拉选框 */
        .select-wrapper {
            position: relative;
        }
        .select-control {
            width: 100%;
            padding: 13px 16px;
            font-size: 0.95rem;
            font-family: inherit;
            color: var(--text-primary);
            background: rgba(255, 255, 255, 0.55);
            border: 1px solid rgba(0, 0, 0, 0.08);
            border-radius: var(--radius-inner);
            appearance: none;
            cursor: pointer;
            box-sizing: border-box;
            transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);
        }
        .select-control:focus {
            outline: none;
            background: #ffffff;
            border-color: var(--prism-indigo);
            box-shadow: 0 0 0 4px var(--border-focus);
        }
        .select-wrapper::after {
            content: '▼';
            font-size: 0.6rem;
            position: absolute;
            right: 16px;
            top: 50%;
            transform: translateY(-50%);
            pointer-events: none;
            color: var(--text-tertiary);
        }

        /* 苹果风滑动开关 */
        .switch-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 13px 16px;
            background: rgba(255, 255, 255, 0.3);
            border: 1px solid rgba(0, 0, 0, 0.02);
            border-radius: var(--radius-inner);
            margin-bottom: 10px;
            cursor: pointer;
            transition: all 0.2s ease;
            user-select: none;
        }
        .switch-row:hover {
            background: rgba(255, 255, 255, 0.6);
        }
        .switch-row .label-container {
            display: flex;
            flex-direction: column;
            padding-right: 8px;
        }
        .switch-row .label-title {
            font-size: 0.9rem;
            font-weight: 700;
            color: var(--text-primary);
        }
        .switch-row .label-desc {
            font-size: 0.75rem;
            color: var(--text-tertiary);
            margin-top: 2px;
        }
        .apple-switch {
            position: relative;
            width: 46px;
            height: 26px;
            background: #e9e9ea;
            border-radius: 13px;
            transition: background 0.25s cubic-bezier(0.16, 1, 0.3, 1);
        }
        .apple-switch.active {
            background: #34c759;
        }
        .apple-switch .thumb {
            position: absolute;
            top: 2px;
            left: 2px;
            width: 22px;
            height: 22px;
            background: #ffffff;
            border-radius: 50%;
            box-shadow: 0 2px 5px rgba(0, 0, 0, 0.1), 0 1px 1px rgba(0, 0, 0, 0.02);
            transition: transform 0.25s cubic-bezier(0.16, 1, 0.3, 1), width 0.2s ease;
        }
        .apple-switch.active .thumb {
            transform: translateX(20px);
        }
        .switch-row:active .apple-switch .thumb {
            width: 26px;
        }
        .switch-row:active .apple-switch.active .thumb {
            width: 26px;
            transform: translateX(16px);
        }

        /* 手风琴折叠面板 */
        .accordion {
            background: rgba(255, 255, 255, 0.3);
            border: 1px solid rgba(0, 0, 0, 0.02);
            border-radius: var(--radius-inner);
            margin-bottom: 24px;
            overflow: hidden;
            transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);
        }
        .accordion-header {
            padding: 13px 16px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            cursor: pointer;
            user-select: none;
        }
        .accordion-header:hover {
            background: rgba(255, 255, 255, 0.5);
        }
        .accordion-header .title {
            font-size: 0.85rem;
            font-weight: 700;
            color: var(--text-secondary);
        }
        .accordion-header .arrow {
            font-size: 0.7rem;
            color: var(--text-tertiary);
            transition: transform 0.3s ease;
        }
        .accordion.open .accordion-header .arrow {
            transform: rotate(180deg);
        }
        .accordion-content {
            max-height: 0;
            overflow: hidden;
            transition: max-height 0.4s cubic-bezier(0.16, 1, 0.3, 1);
        }
        .accordion.open .accordion-content {
            max-height: 600px;
        }
        .accordion-inner {
            padding: 0 16px 16px 16px;
            border-top: 1px solid rgba(0, 0, 0, 0.02);
        }

        /* 多选药丸控件 */
        .check-pill-group {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
        }
        .check-pill {
            padding: 8px 14px;
            background: rgba(255, 255, 255, 0.5);
            border: 1px solid rgba(0, 0, 0, 0.05);
            border-radius: 18px;
            font-size: 0.8rem;
            font-weight: 700;
            color: var(--text-secondary);
            cursor: pointer;
            transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);
            user-select: none;
            box-shadow: var(--shadow-button);
        }
        .check-pill:hover {
            background: rgba(255, 255, 255, 0.85);
        }
        .check-pill.active {
            background: var(--text-primary);
            color: #ffffff;
            border-color: var(--text-primary);
            box-shadow: 0 3px 10px rgba(29, 29, 31, 0.12);
        }

        /* 动作按钮区 */
        .actions {
            display: flex;
            flex-direction: column;
            gap: 12px;
            margin-top: 24px;
        }
        .btn-generate {
            width: 100%;
            padding: 15px;
            font-size: 0.95rem;
            font-weight: 800;
            color: #ffffff;
            background: linear-gradient(135deg, var(--prism-indigo) 0%, #4f46e5 100%);
            border: none;
            border-radius: var(--radius-inner);
            cursor: pointer;
            transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);
            box-shadow: 0 4px 16px rgba(99, 102, 241, 0.22), inset 0 1px 1px rgba(255,255,255,0.3);
            letter-spacing: 0.02em;
        }
        .btn-generate:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 24px rgba(99, 102, 241, 0.32);
        }
        .btn-generate:active {
            transform: translateY(0);
            box-shadow: 0 2px 8px rgba(99, 102, 241, 0.18);
        }
        .btn-generate-secondary {
            width: 100%;
            padding: 13px;
            font-size: 0.85rem;
            font-weight: 700;
            color: var(--text-secondary);
            background: rgba(255, 255, 255, 0.5);
            border: 1px solid rgba(0, 0, 0, 0.05);
            border-radius: var(--radius-inner);
            cursor: pointer;
            transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);
            box-shadow: var(--shadow-button);
        }
        .btn-generate-secondary:hover {
            background: rgba(255, 255, 255, 0.85);
            color: var(--text-primary);
        }
        .btn-generate-secondary:active {
            box-shadow: inset 0 2px 4px rgba(0,0,0,0.02);
        }

        /* 导出链接盒 */
        .output-wrapper {
            margin-top: 20px;
            display: none;
            animation: fadeIn 0.4s ease forwards;
        }
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(10px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .output-box {
            background: rgba(255, 255, 255, 0.55);
            border: 2px dashed rgba(99, 102, 241, 0.25);
            border-radius: var(--radius-inner);
            padding: 14px;
            font-family: monospace;
            font-size: 0.75rem;
            color: var(--prism-indigo);
            word-break: break-all;
            cursor: pointer;
            position: relative;
            transition: all 0.3s ease;
            text-align: center;
        }
        .output-box:hover {
            background: #ffffff;
            border-color: var(--prism-indigo);
        }
        .output-tip {
            font-size: 0.7rem;
            color: var(--text-tertiary);
            text-align: center;
            margin-top: 6px;
            font-weight: 500;
        }

        /* 客户端一键导入卡片区 */
        .client-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 12px;
        }
        .btn-client {
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 12px 6px;
            background: rgba(255, 255, 255, 0.65);
            border: 1px solid rgba(0, 0, 0, 0.04);
            border-radius: var(--radius-inner);
            cursor: pointer;
            transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);
            box-shadow: 0 1px 3px rgba(0,0,0,0.01), inset 0 1px 0 rgba(255,255,255,0.7);
        }
        .btn-client:hover {
            transform: translateY(-3px) scale(1.02);
            background: #ffffff;
            box-shadow: 0 6px 14px rgba(0,0,0,0.03);
        }
        .btn-client:active {
            transform: translateY(-1px) scale(0.98);
            box-shadow: inset 0 2px 4px rgba(0, 0, 0, 0.02);
        }
        .btn-client .icon {
            font-size: 1.3rem;
            margin-bottom: 4px;
            transition: transform 0.25s ease;
        }
        .btn-client:hover .icon {
            transform: scale(1.15);
        }
        .btn-client .name {
            font-size: 0.75rem;
            font-weight: 700;
            color: var(--text-secondary);
        }
        .btn-client.clash { border-bottom: 3px solid #5b92e5; }
        .btn-client.stash { border-bottom: 3px solid #58b68a; }
        .btn-client.surge { border-bottom: 3px solid #1a8cff; }
        .btn-client.shadowrocket { border-bottom: 3px solid #4da6ff; }
        .btn-client.sing-box { border-bottom: 3px solid #9966ff; }
        .btn-client.v2ray { border-bottom: 3px solid #cc3300; }

        /* 灵动岛式 Toast */
        .toast-container {
            position: fixed;
            top: 24px;
            left: 50%;
            transform: translateX(-50%);
            z-index: 9999;
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 8px;
            pointer-events: none;
        }
        .toast {
            display: flex;
            align-items: center;
            gap: 8px;
            padding: 9px 18px;
            background: rgba(255, 255, 255, 0.85);
            backdrop-filter: blur(20px);
            -webkit-backdrop-filter: blur(20px);
            border: 1px solid rgba(255, 255, 255, 0.95);
            border-radius: 20px;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.04), 0 1px 2px rgba(0, 0, 0, 0.01);
            transform: translateY(-30px) scale(0.9);
            opacity: 0;
            transition: all 0.4s cubic-bezier(0.175, 0.885, 0.32, 1.25);
        }
        .toast.show {
            transform: translateY(0) scale(1);
            opacity: 1;
        }
        .toast .icon {
            display: flex;
            align-items: center;
            justify-content: center;
            width: 16px;
            height: 16px;
            border-radius: 50%;
            color: #ffffff;
        }
        .toast .icon svg {
            width: 10px;
            height: 10px;
            display: block;
        }
        .toast.success .icon { background: #34c759; }
        .toast.error .icon { background: #ff3b30; }
        .toast.info .icon { background: #007aff; }
        .toast .message {
            font-size: 0.8rem;
            font-weight: 700;
            color: var(--text-primary);
        }

        .footer {
            text-align: center;
            font-size: 0.75rem;
            color: var(--text-tertiary);
            margin-top: 32px;
            font-weight: 500;
        }
        .footer a {
            color: var(--prism-indigo);
            text-decoration: none;
            font-weight: 700;
        }

        @media (max-width: 600px) {
            .app-container {
                margin: 20px 12px;
                padding: 24px 20px;
            }
            .protocol-grid, .client-grid {
                gap: 8px;
            }
            .header h1 {
                font-size: 1.8rem;
            }
        }
    </style>
</head>
<body>
    <div class="prism-bg">
        <div class="glow-orb orb-1"></div>
        <div class="glow-orb orb-2"></div>
        <div class="glow-orb orb-3"></div>
        <div class="glow-orb orb-4"></div>
    </div>
    <div class="noise-overlay"></div>

    <div class="app-container">
        <header class="header">
            <h1>服务器优选工具</h1>
            <p>基于 Cloudflare Workers 的高级节点订阅生成</p>
        </header>

        <!-- 卡片一：核心参数 -->
        <div class="card-section">
            <h3 class="section-title">核心参数配置</h3>
            <div class="field-group">
                <label class="field-label" for="domain">隧道域名</label>
                <input type="text" id="domain" class="input-control" placeholder="输入已绑定CF隧道的域名">
            </div>
            <div class="field-group">
                <label class="field-label" for="uuid">UUID / 密码</label>
                <input type="text" id="uuid" class="input-control" placeholder="输入您的配置 UUID / 密钥">
            </div>
            <div class="field-group">
                <label class="field-label" for="customPath">自定义路径</label>
                <input type="text" id="customPath" class="input-control" placeholder="默认为 / (可选)">
            </div>
        </div>

        <!-- 卡片二：协议与传输 -->
        <div class="card-section">
            <h3 class="section-title">协议与传输层</h3>
            <label class="field-label">启用协议 (多选)</label>
            <div class="protocol-grid">
                <div class="protocol-card active" id="btnVL" onclick="toggleProtocol('switchVL', 'btnVL')">
                    <div class="title">VLESS</div>
                    <div class="status-indicator"></div>
                </div>
                <div class="protocol-card" id="btnTJ" onclick="toggleProtocol('switchTJ', 'btnTJ')">
                    <div class="title">Trojan</div>
                    <div class="status-indicator"></div>
                </div>
                <div class="protocol-card" id="btnVM" onclick="toggleProtocol('switchVM', 'btnVM')">
                    <div class="title">VMess</div>
                    <div class="status-indicator"></div>
                </div>
            </div>

            <label class="field-label">传输层协议</label>
            <div class="transport-pill-group">
                <div class="transport-pill active" id="transportWS" onclick="selectTransport('ws')">WebSocket</div>
                <div class="transport-pill" id="transportXHTTP" onclick="selectTransport('xhttp')">XHTTP</div>
            </div>

            <div id="xhttpConfigArea" class="xhttp-config-area" style="display: none;">
                <div class="field-group" style="margin-top: 16px;">
                    <label class="field-label" for="xhttpMode">XHTTP 运行模式</label>
                    <div class="select-wrapper">
                        <select id="xhttpMode" class="select-control">
                            <option value="stream-up">stream-up (默认，Cloudflare H2 性能优先)</option>
                            <option value="auto">auto (自动/兼容)</option>
                            <option value="packet-up">packet-up (CDN 兼容兜底)</option>
                            <option value="stream-one">stream-one (单请求，高级)</option>
                        </select>
                    </div>
                </div>
                <div class="field-group">
                    <label class="field-label" for="xhttpPadding">XHTTP 混淆填充字节 (可选)</label>
                    <input type="text" id="xhttpPadding" class="input-control" placeholder="例如: 100-1000">
                </div>
            </div>
        </div>

        <!-- 卡片三：智能优选数据源 -->
        <div class="card-section">
            <h3 class="section-title">智能优选数据源</h3>
            
            <div class="switch-row" onclick="toggleSwitch('switchDomain')">
                <div class="label-container">
                    <span class="label-title">域名模式优选</span>
                    <span class="label-desc">抓取 WeTest/Argo 等动态优化域名</span>
                </div>
                <div class="apple-switch active" id="switchDomain">
                    <div class="thumb"></div>
                </div>
            </div>

            <div class="switch-row" onclick="toggleSwitch('switchIP')">
                <div class="label-container">
                    <span class="label-title">IP 模式优选</span>
                    <span class="label-desc">抓取可用直连的 CDN 优选 IP 数据</span>
                </div>
                <div class="apple-switch active" id="switchIP">
                    <div class="thumb"></div>
                </div>
            </div>

            <div class="switch-row" onclick="toggleSwitch('switchGitHub')">
                <div class="label-container">
                    <span class="label-title">GitHub 独立源</span>
                    <span class="label-desc">使用 GitHub 订阅源数据优化线路</span>
                </div>
                <div class="apple-switch active" id="switchGitHub">
                    <div class="thumb"></div>
                </div>
            </div>

            <div class="switch-row" onclick="toggleSwitch('switchTLS')">
                <div class="label-container">
                    <span class="label-title">仅支持 TLS</span>
                    <span class="label-desc">过滤并仅保留开启 TLS 加密的安全节点</span>
                </div>
                <div class="apple-switch active" id="switchTLS">
                    <div class="thumb"></div>
                </div>
            </div>
        </div>

        <!-- 卡片四：高级过滤 (手风琴) -->
        <div class="accordion" id="advancedAccordion">
            <div class="accordion-header" onclick="toggleAccordion()">
                <span class="title">高级过滤与自定义配置</span>
                <span class="arrow">▼</span>
            </div>
            <div class="accordion-content">
                <div class="accordion-inner">
                    <div class="field-group">
                        <label class="field-label">网络协议支持</label>
                        <div class="check-pill-group">
                            <div class="check-pill active" onclick="toggleCheckPill(this, 'ipv4Enabled')">
                                <input type="checkbox" id="ipv4Enabled" checked style="display:none;">
                                <span>IPv4</span>
                            </div>
                            <div class="check-pill active" onclick="toggleCheckPill(this, 'ipv6Enabled')">
                                <input type="checkbox" id="ipv6Enabled" checked style="display:none;">
                                <span>IPv6</span>
                            </div>
                        </div>
                    </div>

                    <div class="field-group">
                        <label class="field-label">目标运营商支持</label>
                        <div class="check-pill-group">
                            <div class="check-pill active" onclick="toggleCheckPill(this, 'ispMobile')">
                                <input type="checkbox" id="ispMobile" checked style="display:none;">
                                <span>中国移动</span>
                            </div>
                            <div class="check-pill active" onclick="toggleCheckPill(this, 'ispUnicom')">
                                <input type="checkbox" id="ispUnicom" checked style="display:none;">
                                <span>中国联通</span>
                            </div>
                            <div class="check-pill active" onclick="toggleCheckPill(this, 'ispTelecom')">
                                <input type="checkbox" id="ispTelecom" checked style="display:none;">
                                <span>中国电信</span>
                            </div>
                        </div>
                    </div>

                    <div class="field-group" id="githubUrlArea" style="display: block;">
                        <label class="field-label" for="githubUrl">GitHub 独立源自定义 URL</label>
                        <input type="text" id="githubUrl" class="input-control" placeholder="留空则使用默认配置源">
                    </div>

                    <div class="field-group">
                        <label class="field-label" for="customDomains">自定义优选域名列表</label>
                        <textarea id="customDomains" class="input-control" rows="3" placeholder="多域名请使用英文逗号分隔 (可选)"></textarea>
                    </div>
                </div>
            </div>
        </div>

        <div class="actions">
            <button type="button" class="btn-generate" onclick="generateDirectLink(true)">
                生成并复制通用订阅
            </button>
            <button type="button" class="btn-generate-secondary" onclick="copyCurrentLink()">
                仅复制基础配置链接
            </button>
        </div>

        <div class="output-wrapper" id="outputWrapper">
            <div class="output-box" id="clientSubscriptionUrl" onclick="copyGeneratedLinkText()"></div>
            <div class="output-tip">点击链接框可直接复制订阅地址</div>
        </div>

        <div class="card-section" style="margin-top: 32px; border-top: 1px solid rgba(0,0,0,0.03); padding-top: 20px;">
            <h3 class="section-title" style="text-align: center; margin-bottom: 16px;">一键拉起客户端导入</h3>
            <div class="client-grid">
                <div class="btn-client clash" onclick="generateClientLink('clash', 'CLASH')">
                    <span class="icon">✈</span>
                    <span class="name">Clash</span>
                </div>
                <div class="btn-client stash" onclick="generateClientLink('clash', 'STASH')">
                    <span class="icon">🦚</span>
                    <span class="name">Stash</span>
                </div>
                <div class="btn-client surge" onclick="generateClientLink('surge', 'SURGE')">
                    <span class="icon">🚀</span>
                    <span class="name">Surge</span>
                </div>
                <div class="btn-client shadowrocket" onclick="generateClientLink('v2ray', 'Shadowrocket')">
                    <span class="icon">🚀</span>
                    <span class="name">Rocket</span>
                </div>
                <div class="btn-client sing-box" onclick="generateClientLink('sing-box', 'SING-BOX')">
                    <span class="icon">📦</span>
                    <span class="name">Sing-Box</span>
                </div>
                <div class="btn-client v2ray" onclick="generateClientLink('v2ray', 'V2RAY')">
                    <span class="icon">🔗</span>
                    <span class="name">通用导入</span>
                </div>
            </div>
        </div>
    </div>

    <footer class="footer">
        服务器优选工具 • 基于 Cloudflare Workers 构建 • <a href="https://github.com/byJoey/yx-auto" target="_blank">GitHub 项目</a>
    </footer>

    <script>
        const SUB_CONVERTER_URL = "${scu}";
        let switches = {
            switchDomain: true,
            switchIP: true,
            switchGitHub: true,
            switchVL: true,
            switchTJ: false,
            switchVM: false,
            switchTLS: true
        };
        let selectedTransport = 'ws';
        let selectedXhttpMode = 'stream-up';
        let lastGeneratedUrl = '';

        function showToast(msg, type = 'success') {
            let container = document.getElementById('toastContainer');
            if (!container) {
                container = document.createElement('div');
                container.id = 'toastContainer';
                container.className = 'toast-container';
                document.body.appendChild(container);
            }
            const toast = document.createElement('div');
            toast.className = 'toast ' + type;
            let iconHtml = '';
            if (type === 'success') {
                iconHtml = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>';
            } else if (type === 'error') {
                iconHtml = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>';
            } else {
                iconHtml = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>';
            }
            toast.innerHTML = '<div class="icon">' + iconHtml + '</div><div class="message">' + msg + '</div>';
            container.appendChild(toast);
            
            toast.offsetHeight;
            toast.classList.add('show');
            
            setTimeout(() => {
                toast.classList.remove('show');
                setTimeout(() => toast.remove(), 400);
            }, 3000);
        }

        window.alert = function(msg) {
            showToast(msg, 'error');
        };

        function copyText(text, successMsg) {
            if (!text) return;
            navigator.clipboard.writeText(text).then(function() {
                showToast(successMsg || '已成功复制到剪贴板', 'success');
            }).catch(function() {
                const textArea = document.createElement("textarea");
                textArea.value = text;
                textArea.style.position = "fixed";
                document.body.appendChild(textArea);
                textArea.focus();
                textArea.select();
                try {
                    document.execCommand('copy');
                    showToast(successMsg || '已成功复制到剪贴板', 'success');
                } catch (err) {
                    showToast('复制失败，请手动选取文本', 'error');
                }
                document.body.removeChild(textArea);
            });
        }

        function toggleAccordion() {
            const accordion = document.getElementById('advancedAccordion');
            accordion.classList.toggle('open');
        }

        function toggleSwitch(id) {
            switches[id] = !switches[id];
            document.getElementById(id).classList.toggle('active', switches[id]);
            if (id === 'switchGitHub') {
                document.getElementById('githubUrlArea').style.display = switches[id] ? 'block' : 'none';
            }
        }

        function toggleProtocol(switchId, buttonId) {
            switches[switchId] = !switches[switchId];
            document.getElementById(buttonId).classList.toggle('active', switches[switchId]);
        }

        function selectTransport(type) {
            selectedTransport = type === 'xhttp' ? 'xhttp' : 'ws';
            const ws = document.getElementById('transportWS');
            const xh = document.getElementById('transportXHTTP');
            ws.classList.toggle('active', selectedTransport === 'ws');
            xh.classList.toggle('active', selectedTransport === 'xhttp');
            
            const area = document.getElementById('xhttpConfigArea');
            if (selectedTransport === 'xhttp') {
                area.style.display = 'block';
            } else {
                area.style.display = 'none';
            }
        }

        function toggleCheckPill(el, checkboxId) {
            const checkbox = document.getElementById(checkboxId);
            checkbox.checked = !checkbox.checked;
            el.classList.toggle('active', checkbox.checked);
        }

        function showUrl(url) {
            const el = document.getElementById('clientSubscriptionUrl');
            el.textContent = url;
            document.getElementById('outputWrapper').style.display = 'block';
            lastGeneratedUrl = url;
        }

        function copyGeneratedLinkText() {
            const text = document.getElementById('clientSubscriptionUrl').textContent;
            if (text) {
                copyText(text, '订阅链接已成功复制到剪贴板');
            }
        }

        function buildSubscriptionUrl() {
            const domain = document.getElementById('domain').value.trim();
            const uuid = document.getElementById('uuid').value.trim();
            const customPath = document.getElementById('customPath').value.trim() || '/';

            if (!domain || !uuid) {
                showToast('请先填写域名和 UUID / Password', 'error');
                return '';
            }
            if (!switches.switchVL && !switches.switchTJ && !switches.switchVM) {
                showToast('请至少选择一个协议（VLESS、Trojan 或 VMess）', 'error');
                return '';
            }

            const baseUrl = new URL(window.location.href).origin;
            let url = baseUrl + '/' + encodeURIComponent(uuid) + '/sub?domain=' + encodeURIComponent(domain);
            url += '&epd=' + (switches.switchDomain ? 'yes' : 'no');
            url += '&epi=' + (switches.switchIP ? 'yes' : 'no');
            url += '&egi=' + (switches.switchGitHub ? 'yes' : 'no');

            const githubUrl = document.getElementById('githubUrl').value.trim();
            const customDomains = document.getElementById('customDomains').value.trim();

            if (githubUrl) url += '&piu=' + encodeURIComponent(githubUrl);
            if (customDomains) url += '&cpd=' + encodeURIComponent(customDomains);

            if (switches.switchVL) url += '&ev=yes';
            if (switches.switchTJ) url += '&et=yes';
            if (switches.switchVM) url += '&mess=yes';

            if (!document.getElementById('ipv4Enabled').checked) url += '&ipv4=no';
            if (!document.getElementById('ipv6Enabled').checked) url += '&ipv6=no';
            if (!document.getElementById('ispMobile').checked) url += '&ispMobile=no';
            if (!document.getElementById('ispUnicom').checked) url += '&ispUnicom=no';
            if (!document.getElementById('ispTelecom').checked) url += '&ispTelecom=no';

            if (switches.switchTLS) url += '&dkby=yes';

            if (selectedTransport === 'xhttp') {
                url += '&tp=xhttp';
                url += '&xhm=' + encodeURIComponent(selectedXhttpMode);
                const xhttpPadding = document.getElementById('xhttpPadding').value.trim();
                if (xhttpPadding) url += '&xpb=' + encodeURIComponent(xhttpPadding);
            }

            if (customPath && customPath !== '/') {
                url += '&path=' + encodeURIComponent(customPath);
            }

            return url;
        }

        function generateDirectLink(copyAfterGenerate) {
            const url = buildSubscriptionUrl();
            if (!url) return '';
            showUrl(url);
            if (copyAfterGenerate) copyText(url, '订阅链接已成功生成并复制');
            return url;
        }

        function copyCurrentLink() {
            const url = buildSubscriptionUrl();
            if (!url) return;
            showUrl(url);
            copyText(url, '配置链接已复制到剪贴板');
        }

        function tryOpenApp(schemeUrl, fallbackCallback, timeout) {
            timeout = timeout || 2500;
            let appOpened = false;
            let callbackExecuted = false;
            const startTime = Date.now();

            const blurHandler = function() {
                if (Date.now() - startTime < 3000 && !callbackExecuted) appOpened = true;
            };
            const hiddenHandler = function() {
                if (Date.now() - startTime < 3000 && !callbackExecuted) appOpened = true;
            };

            window.addEventListener('blur', blurHandler);
            document.addEventListener('visibilitychange', hiddenHandler);

            const iframe = document.createElement('iframe');
            iframe.style.display = 'none';
            iframe.style.width = '1px';
            iframe.style.height = '1px';
            iframe.src = schemeUrl;
            document.body.appendChild(iframe);

            setTimeout(function() {
                if (iframe.parentNode) iframe.parentNode.removeChild(iframe);
                window.removeEventListener('blur', blurHandler);
                document.removeEventListener('visibilitychange', hiddenHandler);
                if (!callbackExecuted) {
                    callbackExecuted = true;
                    if (!appOpened && fallbackCallback) fallbackCallback();
                }
            }, timeout);
        }

        function generateClientLink(clientType, clientName) {
            const subscriptionUrl = buildSubscriptionUrl();
            if (!subscriptionUrl) return;

            let finalUrl = subscriptionUrl;
            let schemeUrl = '';
            let displayName = clientName || '';

            if (clientType === 'v2ray') {
                showUrl(finalUrl);
                if (clientName === 'Shadowrocket') schemeUrl = 'shadowrocket://add/' + encodeURIComponent(finalUrl);
                else if (clientName === 'V2RAYNG') schemeUrl = 'v2rayng://install?url=' + encodeURIComponent(finalUrl);
                else if (clientName === 'NEKORAY') schemeUrl = 'nekoray://install-config?url=' + encodeURIComponent(finalUrl);
            } else {
                if (selectedTransport === 'xhttp' && clientType === 'clash') {
                    finalUrl = subscriptionUrl + '&target=clash';
                } else {
                    finalUrl = SUB_CONVERTER_URL + '?target=' + clientType + '&url=' + encodeURIComponent(subscriptionUrl) + '&insert=false&emoji=true&list=false&xudp=false&udp=false&tfo=false&expand=true&scv=false&fdn=false&new_name=true';
                }
                showUrl(finalUrl);

                if (clientType === 'clash') {
                    if (clientName === 'STASH') {
                        schemeUrl = 'stash://install?url=' + encodeURIComponent(finalUrl);
                        displayName = 'STASH';
                    } else {
                        schemeUrl = 'clash://install-config?url=' + encodeURIComponent(finalUrl);
                        displayName = 'CLASH';
                    }
                } else if (clientType === 'surge') {
                    schemeUrl = 'surge:///install-config?url=' + encodeURIComponent(finalUrl);
                    displayName = 'SURGE';
                } else if (clientType === 'sing-box') {
                    schemeUrl = 'sing-box://install-config?url=' + encodeURIComponent(finalUrl);
                    displayName = 'SING-BOX';
                } else if (clientType === 'loon') {
                    schemeUrl = 'loon://install?url=' + encodeURIComponent(finalUrl);
                    displayName = 'LOON';
                } else if (clientType === 'quanx') {
                    schemeUrl = 'quantumult-x://install-config?url=' + encodeURIComponent(finalUrl);
                    displayName = 'QUANTUMULT X';
                }
            }

            if (schemeUrl) {
                tryOpenApp(schemeUrl, function() {
                    copyText(finalUrl, displayName + ' 订阅已复制，拉起客户端失败时可手动导入');
                });
            } else {
                copyText(finalUrl, displayName + ' 订阅链接已成功复制');
            }
        }

        document.addEventListener('DOMContentLoaded', () => {
            const xm = document.getElementById('xhttpMode');
            if (xm) {
                xm.addEventListener('change', (e) => {
                    selectedXhttpMode = e.target.value;
                });
            }
        });
    </script>
</body>
</html>`;
}


export default {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);
        const path = url.pathname;

        // 主页
        if (path === '/' || path === '') {
            const scuValue = env?.scu || scu;
            return new Response(generateHomePageV2(scuValue), {
                headers: { 'Content-Type': 'text/html; charset=utf-8' }
            });
        }

        // 测试优选API API: /test-optimize-api?url=xxx&port=443
        if (path === '/test-optimize-api') {
            if (request.method === 'OPTIONS') {
                return new Response(null, {
                    headers: {
                        'Access-Control-Allow-Origin': '*',
                        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
                        'Access-Control-Allow-Headers': 'Content-Type'
                    }
                });
            }

            const apiUrl = url.searchParams.get('url');
            const port = url.searchParams.get('port') || '443';
            const timeout = parseInt(url.searchParams.get('timeout') || '3000');

            if (!apiUrl) {
                return new Response(JSON.stringify({
                    success: false,
                    error: '缺少url参数'
                }), {
                    status: 400,
                    headers: {
                        'Content-Type': 'application/json; charset=utf-8',
                        'Access-Control-Allow-Origin': '*'
                    }
                });
            }

            try {
                const results = await 请求优选API([apiUrl], port, timeout);
                return new Response(JSON.stringify({
                    success: true,
                    results: results,
                    total: results.length,
                    message: `成功获取 ${results.length} 个优选IP`
                }, null, 2), {
                    headers: {
                        'Content-Type': 'application/json; charset=utf-8',
                        'Access-Control-Allow-Origin': '*'
                    }
                });
            } catch (error) {
                return new Response(JSON.stringify({
                    success: false,
                    error: error.message
                }), {
                    status: 500,
                    headers: {
                        'Content-Type': 'application/json; charset=utf-8',
                        'Access-Control-Allow-Origin': '*'
                    }
                });
            }
        }

        // 订阅请求格式: /{UUID或Password}/sub?domain=xxx&epd=yes&epi=yes&egi=yes
        const pathMatch = path.match(/^\/([^\/]+)\/sub$/);
        if (pathMatch) {
            const uuid = safeDecodePathSegment(pathMatch[1]);

            const domain = url.searchParams.get('domain');
            if (!domain) {
                return new Response('缺少域名参数', { status: 400 });
            }

            // 从URL参数获取配置。使用局部配置，避免 Worker 并发请求之间串值。
            const epdEnabled = url.searchParams.get('epd') !== 'no';
            const epiEnabled = url.searchParams.get('epi') !== 'no';
            const egiEnabled = url.searchParams.get('egi') !== 'no';
            const nativeEnabled = url.searchParams.get('native') !== 'no';
            const transportValue = normalizeTransport(url.searchParams.get('tp') || transport);
            const defaultXhttpMode = transportValue === 'xhttp' ? 'stream-up' : 'auto';
            const xhttpMode = normalizeXhttpMode(url.searchParams.get('xhm') || url.searchParams.get('xhttpMode') || defaultXhttpMode);
            const xhttpPadding = normalizeXhttpPadding(url.searchParams.get('xpb') || url.searchParams.get('x_padding_bytes'));
            const piu = url.searchParams.get('piu') || defaultIPURL;

            // 解析自定义优选域名参数
            const cpdParam = url.searchParams.get('cpd') || '';
            const customPreferredDomainsList = cpdParam ? cpdParam.split(/[\n,，\s]+/).map(d => d.trim()).filter(d => d && d.includes('.')) : [];

            // 协议选择
            const evEnabled = url.searchParams.get('ev') === 'yes' || (url.searchParams.get('ev') === null && ev);
            const etEnabled = url.searchParams.get('et') === 'yes';
            const vmEnabled = url.searchParams.get('mess') === 'yes';

            // IPv4/IPv6选择
            const ipv4Enabled = url.searchParams.get('ipv4') !== 'no';
            const ipv6Enabled = url.searchParams.get('ipv6') !== 'no';

            // 运营商选择
            const ispMobile = url.searchParams.get('ispMobile') !== 'no';
            const ispUnicom = url.searchParams.get('ispUnicom') !== 'no';
            const ispTelecom = url.searchParams.get('ispTelecom') !== 'no';

            // TLS控制
            const disableNonTLS = url.searchParams.get('dkby') === 'yes';

            // 自定义路径
            const customPath = url.searchParams.get('path') || '/';

            return await handleSubscriptionRequest(request, uuid, domain, piu, ipv4Enabled, ipv6Enabled, ispMobile, ispUnicom, ispTelecom, evEnabled, etEnabled, vmEnabled, disableNonTLS, customPath, customPreferredDomainsList, {
                epdEnabled,
                epiEnabled,
                egiEnabled,
                nativeEnabled,
                transport: transportValue,
                xhttpMode,
                xhttpPadding
            });
        }

        return new Response('Not Found', { status: 404 });
    }
};
