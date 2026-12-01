import { createClashDnsProxyGroup } from './builtin-rules-provider.js';
import { DNS_PROXY_GROUP, hasDnsOverride, resolveSafeDnsConfig } from './safe-dns.js';

export function applyClashDnsOverride(config, override, options = {}) {
    const dns = hasDnsOverride(override) ? resolveSafeDnsConfig(override, options) : undefined;
    if (dns) config.dns = dns;
    else delete config.dns;

    const groups = config['proxy-groups'];
    if (!Array.isArray(groups)) return;
    if (dns && JSON.stringify(dns).includes(`#${DNS_PROXY_GROUP}`)) {
        if (!groups.some(group => group.name === DNS_PROXY_GROUP)) {
            groups.push(createClashDnsProxyGroup(config.proxies));
        }
    } else {
        config['proxy-groups'] = groups.filter(group => group.name !== DNS_PROXY_GROUP);
    }
}
