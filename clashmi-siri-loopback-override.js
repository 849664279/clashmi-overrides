// Clash Mi JS override: Siri AI / Apple Intelligence 分流 + Skydive loopback
// 规则模式下把 Siri AI 相关域名强制走代理组，其余流量按订阅原规则。
function main(config) {
  if (!config || typeof config !== 'object') return config;

  // --- Skydive loopback (保留原有) ---
  if (!config.tun || typeof config.tun !== 'object' || Array.isArray(config.tun)) config.tun = {};
  config.tun.enable = true;
  config.tun['loopback-address'] = ['10.7.0.1'];

  // --- 嗅探：让系统进程的加密流量也能按域名分流 ---
  if (!config.sniffer || typeof config.sniffer !== 'object') config.sniffer = {};
  config.sniffer.enable = true;
  config.sniffer['parse-pure-ip'] = true;
  if (!config.sniffer.sniff || typeof config.sniffer.sniff !== 'object') config.sniffer.sniff = {};
  config.sniffer.sniff.TLS = { ports: [443, 8443] };
  config.sniffer.sniff.HTTP = { ports: [80, '8080-8880'] };
  config.sniffer.sniff.QUIC = { ports: [443] };

  // --- 找代理组：优先常见主选择组，否则第一个非 DIRECT 组 ---
  var groups = Array.isArray(config['proxy-groups']) ? config['proxy-groups'] : [];
  var names = groups.map(function (g) { return g && g.name; }).filter(Boolean);
  var preferred = ['Default Proxy', '节点选择', '🚀 节点选择', 'Proxy', 'PROXY', '代理', '手动选择', 'Select'];
  var target = null;
  for (var i = 0; i < preferred.length; i++) {
    if (names.indexOf(preferred[i]) !== -1) { target = preferred[i]; break; }
  }
  if (!target) {
    // 优先手动选择组 (select)，避开自动测速/故障转移组，避免 Siri 出口乱跳
    for (var j = 0; j < groups.length; j++) {
      var g = groups[j];
      if (g && g.name && g.type === 'select') { target = g.name; break; }
    }
  }
  if (!target) {
    for (var k = 0; k < groups.length; k++) {
      var g2 = groups[k];
      if (g2 && g2.name && g2.type !== 'direct') { target = g2.name; break; }
    }
  }
  if (!target) return config; // 没找到代理组就不动规则，避免写坏配置

  var domains = [
    // Siri / 听写 / 搜索 (Apple 官方企业网络文档)
    'DOMAIN,guzzoni.apple.com',
    'DOMAIN,guzzoni-apple-com.v.aaplimg.com',
    'DOMAIN-SUFFIX,smoot.apple.com',
    'DOMAIN,api-siri-prod.apple.com',
    'DOMAIN-SUFFIX,siri.apple.com',
    'DOMAIN,dejavu.apple.com',
    'DOMAIN,sequoia.apple.com',
    // Private Cloud Compute / Apple Intelligence 扩展 (ChatGPT 走 apple-relay)
    'DOMAIN-SUFFIX,apple-relay.apple.com',
    'DOMAIN-SUFFIX,apple-relay.cloudflare.com',
    'DOMAIN-SUFFIX,apple-relay.fastly-edge.com',
    'DOMAIN,cp4.cloudflare.com',
    'DOMAIN-SUFFIX,apple-relay.mask.apple-dns.net',
    'DOMAIN-SUFFIX,apple-carry-relay.cloudflare.com',
    'DOMAIN-SUFFIX,apple-relay.akamaized.net',
    // 地区校验 / 网关 / 令牌
    'DOMAIN,gspe1-ssl.ls.apple.com',
    'DOMAIN,gateway.icloud.com',
    'DOMAIN,mask-api.icloud.com',
    'DOMAIN,amp-api.apps.apple.com',
    'DOMAIN-SUFFIX,apple-cloudkit.com',
    // ChatGPT 扩展直连 OpenAI 的部分
    'DOMAIN-SUFFIX,openai.com',
    'DOMAIN-SUFFIX,chatgpt.com',
    'DOMAIN-SUFFIX,oaistatic.com',
    'DOMAIN-SUFFIX,oaiusercontent.com',
    // v2: 整个 Apple 域名走代理 (地区校验可能藏在任意子域)
    'DOMAIN-SUFFIX,apple.com',
    'DOMAIN-SUFFIX,icloud.com',
    'DOMAIN-SUFFIX,me.com',
    'DOMAIN-SUFFIX,aaplimg.com',
    'DOMAIN-SUFFIX,apple-dns.net',
    'DOMAIN-SUFFIX,mzstatic.com',
    // ChatGPT Dot 语音 (实时语音走 WebRTC/UDP + 第三方媒体域名)
    'DOMAIN-SUFFIX,dotmail.com',
    'DOMAIN-SUFFIX,livekit.cloud',
    'DOMAIN-SUFFIX,twilio.com',
    'DOMAIN-SUFFIX,agora.io',
    'DOMAIN-SUFFIX,daily.co',
    'DOMAIN-SUFFIX,ably.io',
    'DOMAIN-SUFFIX,pubnub.com'
  ];

  if (!Array.isArray(config.rules)) config.rules = [];
  var rules = domains.map(function (d) { return d + ',' + target; });
  // 微信强制直连 (置顶，优先于 UDP 兜底)：图片/语音/视频不绕台湾，也避免异地登录验证
  var wechat = ['weixin.qq.com','wx.qq.com','qpic.cn','qlogo.cn','gtimg.cn','servicewechat.com','wxapp.tc.qq.com','mmsns.qpic.cn','video.qq.com'];
  rules = wechat.map(function (d) { return 'DOMAIN-SUFFIX,' + d + ',DIRECT'; }).concat(rules);
  rules.push('IP-CIDR,17.0.0.0/8,' + target + ',no-resolve');
  rules.push('IP-CIDR,10.7.0.1/32,DIRECT,no-resolve');
  rules.push('NETWORK,UDP,' + target); // WebRTC 媒体流 UDP 兜底走代理，置于订阅规则之前
  // 去掉旧的同名规则后置顶，保证优先于订阅里的 Apple 直连规则
  var domainSet = {};
  domains.forEach(function (d) { domainSet[d] = true; });
  config.rules = config.rules.filter(function (r) {
    if (typeof r !== 'string') return true;
    var parts = r.split(',');
    var key = parts.slice(0, 2).join(',');
    return !domainSet[key] && r !== 'IP-CIDR,10.7.0.1/32,DIRECT,no-resolve';
  });
  config.rules = rules.concat(config.rules);
  // v3: 兜底走代理 (订阅规则没覆盖的外网域名不再直连)，国内域名仍按订阅原规则直连
  config.rules = config.rules.filter(function (r) {
    return !(typeof r === 'string' && r.indexOf('MATCH,') === 0);
  });
  config.rules.push('MATCH,' + target);
  return config;
}
