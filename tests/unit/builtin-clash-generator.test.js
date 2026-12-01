import { describe, it, expect } from 'vitest';
import yaml from 'js-yaml';
import { generateBuiltinClashConfig, generateProxiesOnly } from '../../functions/modules/subscription/builtin-clash-generator.js';
import { SOCKS5_GROUP } from '../../functions/modules/subscription/protocol-groups.js';

describe('Clash 内置生成器', () => {
    it('应将无认证 HTTP URL 转换为 Clash HTTP 代理', () => {
        const parsed = yaml.load(generateProxiesOnly('http://192.0.2.10:9002#no-auth'));

        expect(parsed.proxies).toHaveLength(1);
        expect(parsed.proxies[0]).toMatchObject({
            name: expect.stringContaining('no-auth'),
            type: 'http',
            server: '192.0.2.10',
            port: 9002,
            username: '',
            password: '',
            udp: false,
        });
    });

    it('应清理节点列表中的控制字符', () => {
        const nodeWithControl = 'ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@1.2.3.4:8388#Test\x00SS';
        const result = generateBuiltinClashConfig(nodeWithControl);
        expect(result).toContain('TestSS');
    });

    it('proxies-only 也应清理控制字符', () => {
        const nodeWithControl = 'ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@1.2.3.4:8388#Test\x00SS';
        const result = generateProxiesOnly(nodeWithControl);
        expect(result).toContain('TestSS');
    });

    it('未配置 DNS 覆写时不内置 dns，配置后才注入安全 DNS', () => {
        const withoutOverride = generateBuiltinClashConfig(
            ['trojan://fake@127.0.0.1:443#伪节点', 'trojan://real@example.com:443#真实节点'].join('\n')
        );
        const withoutDns = yaml.load(withoutOverride);

        expect(withoutDns.proxies.map((proxy) => proxy.server)).toEqual(['example.com']);
        expect(withoutDns['allow-lan']).toBe(false);
        expect(withoutDns['bind-address']).toBe('127.0.0.1');
        expect(withoutDns['external-controller']).toBe('127.0.0.1:9090');
        expect(withoutDns.sniffer?.enable).toBe(true);
        expect(withoutDns.dns).toBeUndefined();
        expect(withoutDns['proxy-groups']?.some((group) => group.name === '🌐 DNS 出口')).toBe(false);

        const withOverride = generateBuiltinClashConfig(
            ['trojan://real@example.com:443#真实节点'].join('\n'),
            {
                customDnsOverride: 'nameserver:\n  - https://dns.google/dns-query',
            }
        );
        const withDns = yaml.load(withOverride);

        expect(withDns.dns.ipv6).toBe(false);
        expect(withDns.dns['enhanced-mode']).toBe('fake-ip');
        expect(withDns.dns['respect-rules']).toBe(true);
        expect(withDns.dns.nameserver).toContain('https://dns.google/dns-query#🌐 DNS 出口');
        expect(withDns.dns['nameserver-policy']['geosite:cn']).toEqual([
            '223.5.5.5',
            '119.29.29.29',
        ]);
        expect(withDns['proxy-groups']?.some((group) => group.name === '🌐 DNS 出口')).toBe(true);
    });

    it('should render SS v2ray-plugin mux as a boolean for Clash compatibility', () => {
        const node =
            'ss://MjAyMi1ibGFrZTMtYWVzLTI1Ni1nY206TldSak1UVmxNVFZtTWpnMU5HRTVaRGsxT1dJd1pUUm1ZbVJrTnpkaU5qTT0@cf.090227.xyz:8080?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dss.2227tsj.workers.dev%3Bpath%3D%2F%3Fenc%5C%3D2022-blake3-aes-256-gcm%3Bmux%3D0#2022-blake3-aes-256-gcm';
        const result = generateProxiesOnly(node);

        expect(result).toContain('plugin: v2ray-plugin');
        expect(result).toContain('mode: websocket');
        expect(result).toContain('path: /?enc=2022-blake3-aes-256-gcm');
        expect(result).toContain('mux: false');
        expect(result).not.toContain('mux: "0"');
        expect(result).not.toContain("mux: '0'");
    });

    it('应生成可被 YAML 解析的 WireGuard 配置', () => {
        const node =
            'wireguard://privatekey@1.2.3.8:51820?publickey=peerpub&reserved=1,2,3&address=172.16.0.2/32#WG-01';

        const result = generateBuiltinClashConfig(node);
        const parsed = yaml.load(result);

        expect(parsed.proxies[0].type).toBe('wireguard');
        expect(parsed.proxies[0]['remote-dns-resolve']).toBe(true);
    });

    it('不应在 Clash 输出中泄露内部 metadata 字段', () => {
        const node = 'ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@1.2.3.4:8388#HK-Test';

        const fullConfig = yaml.load(generateBuiltinClashConfig(node));
        const proxiesOnly = yaml.load(generateProxiesOnly(node));

        expect(fullConfig.proxies[0]).not.toHaveProperty('metadata');
        expect(proxiesOnly.proxies[0]).not.toHaveProperty('metadata');
    });

    it('应将 TUIC URL 的 congestion_control 转为 Clash/Mihomo 兼容字段', () => {
        const node =
            'tuic://uuid-tuic:pass-tuic@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3&allow_insecure=1#TUICNode';

        const fullConfig = yaml.load(generateBuiltinClashConfig(node));
        const proxiesOnly = yaml.load(generateProxiesOnly(node));

        for (const parsed of [fullConfig, proxiesOnly]) {
            expect(parsed.proxies[0].type).toBe('tuic');
            expect(parsed.proxies[0]['congestion-controller']).toBe('bbr');
            expect(parsed.proxies[0]).not.toHaveProperty('congestion-control');
            expect(parsed.proxies[0]['udp-relay-mode']).toBe('native');
        }
    });

    it('应保留 TUIC URL 中包含特殊字符的密码且不污染 server', () => {
        const node =
            'tuic://11111111-1111-1111-1111-111111111111:p%40ss%3Aword@tuic.example.com:443?sni=tuic.example.com&alpn=h3#TUICNode';

        const fullConfig = yaml.load(generateBuiltinClashConfig(node));
        const proxy = fullConfig.proxies[0];

        expect(proxy.type).toBe('tuic');
        expect(proxy.server).toBe('tuic.example.com');
        expect(proxy.uuid).toBe('11111111-1111-1111-1111-111111111111');
        expect(proxy.password).toBe('p@ss:word');
        expect(proxy.alpn).toEqual(['h3']);
    });

    it('应将用户自定义地区覆盖规则应用到内置策略组', () => {
        const nodes = [
            'trojan://password@1.2.3.4:443#机场A 新加坡 原生',
            'trojan://password@1.2.3.5:443#机场A US-West',
        ].join('\n');

        const fullConfig = yaml.load(
            generateBuiltinClashConfig(nodes, {
                regionOverrides: [{ pattern: '新加坡 原生', region: '美国' }],
            })
        );
        const usGroup = fullConfig['proxy-groups'].find((group) => group.name === '🇺🇸 美国节点');
        const sgGroup = fullConfig['proxy-groups'].find((group) => group.name === '🇸🇬 狮城节点');

        expect(usGroup.proxies).toContain('🇸🇬 机场A 新加坡 原生');
        expect(usGroup.proxies).toContain('🇺🇸 机场A US-West');
        expect(sgGroup).toBeUndefined();
    });

    it('应为主要 AI 服务生成独立的代理组且不允许 DIRECT', () => {
        const parsed = yaml.load(
            generateBuiltinClashConfig('trojan://password@example.com:443#US-01')
        );

        for (const name of [
            '🤖 智能 AI',
            '🤖 OpenAI',
            '🤖 Claude',
            '🤖 Gemini',
            '🤖 Grok',
            '🤖 Perplexity',
            '🤖 Mistral',
        ]) {
            const group = parsed['proxy-groups'].find((item) => item.name === name);
            expect(group, `${name} should exist`).toBeTruthy();
            expect(group.proxies).not.toContain('DIRECT');
        }
        expect(parsed.rules).toContain('DOMAIN-SUFFIX,claude.ai,🤖 Claude');
        expect(parsed.rules).toContain('DOMAIN-SUFFIX,grok.com,🤖 Grok');
    });

    it('does not inject builtin AI groups when ruleLevel is none', () => {
        const parsed = yaml.load(generateBuiltinClashConfig('trojan://password@example.com:443#US-01', { ruleLevel: 'none' }));
        const groupNames = parsed['proxy-groups'].map(group => group.name);

        expect(groupNames).toContain('🚀 节点选择');
        expect(groupNames).not.toEqual(expect.arrayContaining([
            '🤖 AI 自动', '🤖 AI 故障转移', '🤖 智能 AI', '🤖 OpenAI', '🤖 Claude', '🤖 Gemini'
        ]));
        expect(parsed.rules).not.toContain('DOMAIN-SUFFIX,claude.ai,🤖 Claude');
        expect(parsed.rules).not.toContain('DOMAIN-SUFFIX,openai.com,🤖 OpenAI');
    });

    it('groups SOCKS5 proxies separately from auto-select, fallback and manual lists', () => {
        const nodes = [
            'trojan://password@1.2.3.4:443#HK-01',
            'socks5://user:pass@5.6.7.8:1080#Local-SOCKS',
            'socks5://user:pass@5.6.7.8:1081?tls=1#TLS-SOCKS',
            'socks5://user:pass@5.6.7.8:1082#香港 SOCKS'
        ].join('\n');
        const parsed = yaml.load(generateBuiltinClashConfig(nodes));
        const socksNames = parsed.proxies
            .filter(proxy => proxy.type === 'socks5' || proxy.type === 'socks5-tls')
            .map(proxy => proxy.name);
        const socksGroup = parsed['proxy-groups'].find(group => group.name === SOCKS5_GROUP);
        const fallback = parsed['proxy-groups'].find(group => group.name === '🔯 故障转移');
        const auto = parsed['proxy-groups'].find(group => group.name === '♻️ 自动选择');
        const manual = parsed['proxy-groups'].find(group => group.name === '👋 手动切换');
        const select = parsed['proxy-groups'].find(group => group.name === '🚀 节点选择');
        const hk = parsed['proxy-groups'].find(group => group.name === '🇭🇰 香港节点');

        expect(socksNames.length).toBe(3);
        expect(socksGroup?.type).toBe('select');
        expect(socksGroup?.proxies).toEqual(expect.arrayContaining(socksNames));
        expect(fallback.proxies).not.toEqual(expect.arrayContaining(socksNames));
        expect(auto.proxies).not.toEqual(expect.arrayContaining(socksNames));
        expect(manual.proxies).not.toEqual(expect.arrayContaining(socksNames));
        expect(manual.proxies).toContain(SOCKS5_GROUP);
        expect(select.proxies).toContain(SOCKS5_GROUP);
        expect(select.proxies.indexOf(SOCKS5_GROUP)).toBeLessThan(select.proxies.indexOf('DIRECT'));
        if (hk) {
            expect(hk.proxies).not.toEqual(expect.arrayContaining(socksNames));
        }
    });

    it('hysteria2 节点应同时输出 auth 与 password 字段以兼容 Stash', () => {
        const result = generateBuiltinClashConfig(
            'hysteria2://pass123@1.2.3.4:443?sni=1.2.3.4#HY2Node',
            { userAgent: 'Stash/2.5.3' }
        );
        const parsed = yaml.load(result);
        const hy2 = parsed.proxies.find((proxy) => proxy.type === 'hysteria2');

        expect(hy2.password).toBe('pass123');
        expect(hy2.auth).toBe('pass123');
    });

    it('Stash UA 请求时应输出 #SUBSCRIBED 首行以启用自动更新', () => {
        const result = generateBuiltinClashConfig(
            'ss://YWVzLTEyOC1nY206cGFzcw==@1.2.3.4:8388#Test',
            {
                userAgent: 'Stash/2.5.3',
                managedConfigUrl: 'https://sub.example.com/api/sub?token=abc',
            }
        );

        expect(result.startsWith('#SUBSCRIBED https://sub.example.com/api/sub?token=abc\n')).toBe(
            true
        );
    });

    it('普通 Clash UA 不应输出 #SUBSCRIBED 首行', () => {
        const result = generateBuiltinClashConfig(
            'ss://YWVzLTEyOC1nY206cGFzcw==@1.2.3.4:8388#Test',
            {
                userAgent: 'ClashforWindows/0.20.39',
                managedConfigUrl: 'https://sub.example.com/api/sub?token=abc',
            }
        );

        expect(result.startsWith('#SUBSCRIBED')).toBe(false);
    });
});
