// ==================== Y5影院 (jysct15.com) drpy2 规则 ====================
// 接口逆向说明:
//   数据接口: {host}/api/mw-movie/anonymous/...
//   请求头必须携带: sign / t / deviceId / client-type: 1
//   签名算法: sign = SHA1( MD5( 签名串 ) )
//     签名串 = 非空参数按 key 排序 "k1=v1&k2=v2" + "&key=<signKey>&t=<13位毫秒时间戳>"
//     (参数为空时签名串 = "key=<signKey>&t=<...>")
//   接口清单:
//     分类列表 /anonymous/video/list         (type1, pageNum, pageSize, v_class, year, area, lang)
//     搜索     /anonymous/video/searchByWord (keyword, pageNum, pageSize)
//     详情     /anonymous/video/detail       (id)
//     取流     /anonymous/v2/video/episode/url (clientType=1, id=<vodId>, nid=<剧集id>)
//
// drpy2 引擎适配说明(修复点):
//   1. 一级/推荐/搜索 的 js: 代码块由引擎 eval 执行, 返回值被丢弃, 结果必须赋给全局 VODS
//      (原来用 return 会抛 SyntaxError, 导致站点"无法识别/无内容")
//   2. 二级 的 js: 代码块结果必须赋给全局 VOD
//   3. 一级 代码块中筛选变量是 MY_FL (引擎不提供 fl)
//   4. lazy 免嗅探必须配合 play_parse: true 才会生效

var Y5_HOST = 'https://jysct15.com';
var Y5_API = Y5_HOST + '/api/mw-movie';
var Y5_KEY = 'cb808529bae6b6be45ecfab29a4889bc';
// 接口对 UA 无强校验, PC 浏览器 UA 即可; 也可换 WAP: 'Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36'
var Y5_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

// ---------------- UTF-8 编码 ----------------
function y5Utf8Bytes(s) {
    var out = [];
    for (var i = 0; i < s.length; i++) {
        var c = s.charCodeAt(i);
        if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
            var c2 = s.charCodeAt(i + 1);
            if (c2 >= 0xdc00 && c2 <= 0xdfff) { c = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00); i++; }
        }
        if (c < 0x80) { out.push(c); }
        else if (c < 0x800) { out.push(0xc0 | (c >> 6), 0x80 | (c & 63)); }
        else if (c < 0x10000) { out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63)); }
        else { out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63)); }
    }
    return out;
}

// ---------------- MD5 (RFC 1321 标准实现, 常量由 T 表公式生成, 输出16进制小写字符串) ----------------
var y5T = (function () {
    var t = [];
    for (var i = 0; i < 64; i++) { t.push(Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0); }
    return t;
})();

function y5Md5Bytes(bytes) {
    var S1 = [7, 12, 17, 22], S2 = [5, 9, 14, 20], S3 = [4, 11, 16, 23], S4 = [6, 10, 15, 21];
    var st = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476];
    var n = bytes.length;
    var totalLen = (((n + 8) >> 6) + 1) << 6;
    var msg = bytes.slice();
    msg.push(0x80);
    while (msg.length < totalLen) { msg.push(0); }
    var bits = n * 8;
    var hi = Math.floor(bits / 4294967296);
    var lo = (bits >>> 0);
    // 64 位比特长度, 小端序: 低 32 位在前 (m[14]=低字, m[15]=高字)
    msg[totalLen - 8] = lo & 0xff;
    msg[totalLen - 7] = (lo >>> 8) & 0xff;
    msg[totalLen - 6] = (lo >>> 16) & 0xff;
    msg[totalLen - 5] = (lo >>> 24) & 0xff;
    msg[totalLen - 4] = hi & 0xff;
    msg[totalLen - 3] = (hi >>> 8) & 0xff;
    msg[totalLen - 2] = (hi >>> 16) & 0xff;
    msg[totalLen - 1] = (hi >>> 24) & 0xff;
    for (var off = 0; off < totalLen; off += 64) {
        var m = [];
        for (var j = 0; j < 16; j++) {
            m[j] = (msg[off + j * 4]) | (msg[off + j * 4 + 1] << 8) | (msg[off + j * 4 + 2] << 16) | (msg[off + j * 4 + 3] << 24);
        }
        var a = st[0], b = st[1], c = st[2], d = st[3];
        for (var i2 = 0; i2 < 64; i2++) {
            var f, g, s;
            if (i2 < 16) { f = (b & c) | (~b & d); g = i2; s = S1[i2 % 4]; }
            else if (i2 < 32) { f = (d & b) | (~d & c); g = (5 * i2 + 1) % 16; s = S2[i2 % 4]; }
            else if (i2 < 48) { f = b ^ c ^ d; g = (3 * i2 + 5) % 16; s = S3[i2 % 4]; }
            else { f = c ^ (b | ~d); g = (7 * i2) % 16; s = S4[i2 % 4]; }
            var tmp = d;
            d = c;
            c = b;
            var sum = (a + f + y5T[i2] + m[g]) | 0;
            b = (b + ((sum << s) | (sum >>> (32 - s)))) | 0;
            a = tmp;
        }
        st[0] = (st[0] + a) | 0; st[1] = (st[1] + b) | 0;
        st[2] = (st[2] + c) | 0; st[3] = (st[3] + d) | 0;
    }
    var hexchr = '0123456789abcdef';
    var out = '';
    for (var i = 0; i < 4; i++) {
        for (var j2 = 0; j2 < 4; j2++) {
            out += hexchr.charAt((st[i] >> (j2 * 8 + 4)) & 0xf) + hexchr.charAt((st[i] >> (j2 * 8)) & 0xf);
        }
    }
    return out;
}

// ---------------- SHA1 (输出16进制小写字符串) ----------------
function y5Sha1Bytes(bytes) {
    function rol(n, s) { return ((n << s) | (n >>> (32 - s))) | 0; }
    var H = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476, 0xc3d2e1f0 | 0];
    var len = bytes.length;
    var padded = (((len + 8) >> 6) + 1) << 6;
    var msg = [];
    for (var i = 0; i < len; i++) { msg[i] = bytes[i]; }
    msg[len] = 0x80;
    while (msg.length < padded) { msg.push(0); }
    var hi = Math.floor(len * 8 / 4294967296);
    var lo = (len * 8) >>> 0;
    msg[padded - 8] = (hi >>> 24) & 0xff;
    msg[padded - 7] = (hi >>> 16) & 0xff;
    msg[padded - 6] = (hi >>> 8) & 0xff;
    msg[padded - 5] = hi & 0xff;
    msg[padded - 4] = (lo >>> 24) & 0xff;
    msg[padded - 3] = (lo >>> 16) & 0xff;
    msg[padded - 2] = (lo >>> 8) & 0xff;
    msg[padded - 1] = lo & 0xff;
    for (var off = 0; off < padded; off += 64) {
        var w = [];
        for (var j = 0; j < 16; j++) {
            w[j] = ((msg[off + j * 4] << 24) | (msg[off + j * 4 + 1] << 16) |
                    (msg[off + j * 4 + 2] << 8) | msg[off + j * 4 + 3]) | 0;
        }
        for (j = 16; j < 80; j++) {
            w[j] = rol(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
        }
        var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], tmp;
        for (j = 0; j < 80; j++) {
            var f, k;
            if (j < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
            else if (j < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
            else if (j < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc | 0; }
            else { f = b ^ c ^ d; k = 0xca62c1d6 | 0; }
            tmp = (rol(a, 5) + f + e + k + w[j]) | 0;
            e = d; d = c; c = rol(b, 30); b = a; a = tmp;
        }
        H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0;
        H[3] = (H[3] + d) | 0; H[4] = (H[4] + e) | 0;
    }
    var hexchr = '0123456789abcdef';
    var out = '';
    for (i = 0; i < 5; i++) {
        for (var j2 = 7; j2 >= 0; j2--) {
            out += hexchr.charAt((H[i] >>> (j2 * 4)) & 0xf);
        }
    }
    return out;
}

// ---------------- 签名与请求 ----------------
function y5SignStr(params) {
    var keys = [], k;
    for (k in params) {
        var v = String(params[k]);
        if (params[k] !== '' && params[k] !== null && params[k] !== undefined &&
            v !== 'undefined' && v !== 'null') { keys.push(k); }
    }
    keys.sort();
    var h = '';
    for (var i = 0; i < keys.length; i++) {
        if (i > 0) { h += '&'; }
        h += keys[i] + '=' + String(params[keys[i]]);
    }
    var t = String(Date.now());
    return (h ? h + '&' : '') + 'key=' + Y5_KEY + '&t=' + t;
}

function y5Headers(params) {
    var sigStr = y5SignStr(params);
    var sign = y5Sha1Bytes(y5Utf8Bytes(y5Md5Bytes(y5Utf8Bytes(sigStr))));
    return {
        'User-Agent': Y5_UA,
        'Referer': Y5_HOST + '/',
        'client-type': '1',
        'sign': sign,
        't': sigStr.slice(sigStr.lastIndexOf('=') + 1),
        'deviceId': 'drpy-' + (Math.random() * 1e10).toFixed(0),
        'authorization': ''
    };
}

function y5Call(path, params) {
    var p = params || {};
    var headers = y5Headers(p);
    var qs = [];
    for (var k in p) {
        var v = String(p[k]);
        if (v !== '' && v !== 'undefined' && v !== 'null') {
            qs.push(encodeURIComponent(k) + '=' + encodeURIComponent(v));
        }
    }
    var url = Y5_API + path + (qs.length ? '?' + qs.join('&') : '');
    var resp = request(url, { headers: headers, method: 'GET' });
    return JSON.parse(resp);
}

function y5ListToVods(rows) {
    var list = [];
    (rows || []).forEach(function (it) {
        list.push({
            vod_id: String(it.vodId),
            vod_name: it.vodName || '',
            vod_pic: it.vodPic || '',
            vod_remarks: (it.vodYear ? it.vodYear + ' ' : '') + (it.vodClass || '')
        });
    });
    return list;
}

var rule = {
    title: 'Y5影院',
    host: Y5_HOST,
    // 引擎 detail() 用本项把 vod_id 还原成二级入参; 留空则二级 input 为空串, 详情与剧集列表全部拿不到
    detailUrl: 'fyid',
    // 仅作非空占位(引擎 searchParse 在 searchUrl 为空时直接返回 {}), 搜索实际走 搜索 里的 API
    searchUrl: Y5_HOST + '/search/**',
    class_name: '电影&电视剧&综艺&动漫&短剧',
    class_url: '1&2&3&4&88',
    filterable: 1,
    searchable: 1,
    quickSearch: 1,
    play_parse: 1, // 开启 lazy 免嗅探(写数字 1, 比 true 兼容性更好)
    timeout: 20000, // 取流请求的超时(默认5秒); 电视端/模拟器网络慢时 8 秒会超时导致播放报“连接超时”
    // input 形如 vodId-nid-清晰度; 优先取本线路对应的清晰度, 取不到再依次退到最高清晰度和第一条可用地址
    lazy: 'js:var ids=String(input).split("-");var vid=ids[0],nid=ids[1],res=ids[2];var arr=[];for(var k=0;k<2;k++){try{var j=y5Call("/anonymous/v2/video/episode/url",{clientType:"1",id:vid,nid:nid});arr=(j.data||{}).list||[];}catch(e){arr=[];}if(arr.length){break;}}var u="";for(var i=0;i<arr.length;i++){if(arr[i].url&&String(arr[i].resolution)===String(res)){u=arr[i].url;break;}}if(!u){var best=-1;for(var i=0;i<arr.length;i++){if(arr[i].url&&Number(arr[i].resolution)>best){best=Number(arr[i].resolution);u=arr[i].url;}}}if(!u){for(var i=0;i<arr.length;i++){if(arr[i].url){u=arr[i].url;break;}}}if(u){input={parse:0,url:u,jx:0}}',
    filter: {
        '1': [{ key: 'class', name: '类型', value: [{n:'全部',v:''},{n:'喜剧',v:'喜剧'},{n:'动作',v:'动作'},{n:'爱情',v:'爱情'},{n:'科幻',v:'科幻'},{n:'悬疑',v:'悬疑'},{n:'奇幻',v:'奇幻'},{n:'恐怖',v:'恐怖'},{n:'剧情',v:'剧情'},{n:'犯罪',v:'犯罪'},{n:'战争',v:'战争'},{n:'动画',v:'动画'},{n:'纪录片',v:'纪录片'}] },
              { key: 'year', name: '年份', value: [{n:'全部',v:''},{n:'2026',v:'2026'},{n:'2025',v:'2025'},{n:'2024',v:'2024'},{n:'2023',v:'2023'},{n:'2022',v:'2022'},{n:'2021',v:'2021'},{n:'2020',v:'2020'},{n:'更早',v:'2019'}] },
              { key: 'area', name: '地区', value: [{n:'全部',v:''},{n:'中国大陆',v:'中国大陆'},{n:'中国香港',v:'中国香港'},{n:'中国台湾',v:'中国台湾'},{n:'美国',v:'美国'},{n:'日本',v:'日本'},{n:'韩国',v:'韩国'},{n:'英国',v:'英国'},{n:'法国',v:'法国'},{n:'印度',v:'印度'}] },
              { key: 'lang', name: '语言', value: [{n:'全部',v:''},{n:'国语',v:'国语'},{n:'英语',v:'英语'},{n:'粤语',v:'粤语'},{n:'日语',v:'日语'},{n:'韩语',v:'韩语'}] }],
        '2': [{ key: 'class', name: '类型', value: [{n:'全部',v:''},{n:'古装',v:'古装'},{n:'都市',v:'都市'},{n:'悬疑',v:'悬疑'},{n:'爱情',v:'爱情'},{n:'喜剧',v:'喜剧'},{n:'谍战',v:'谍战'},{n:'家庭',v:'家庭'},{n:'历史',v:'历史'},{n:'武侠',v:'武侠'},{n:'仙侠',v:'仙侠'}] },
              { key: 'year', name: '年份', value: [{n:'全部',v:''},{n:'2026',v:'2026'},{n:'2025',v:'2025'},{n:'2024',v:'2024'},{n:'2023',v:'2023'},{n:'2022',v:'2022'},{n:'2021',v:'2021'},{n:'2020',v:'2020'},{n:'更早',v:'2019'}] },
              { key: 'area', name: '地区', value: [{n:'全部',v:''},{n:'中国大陆',v:'中国大陆'},{n:'中国香港',v:'中国香港'},{n:'中国台湾',v:'中国台湾'},{n:'美国',v:'美国'},{n:'韩国',v:'韩国'},{n:'日本',v:'日本'}] },
              { key: 'lang', name: '语言', value: [{n:'全部',v:''},{n:'国语',v:'国语'},{n:'英语',v:'英语'},{n:'粤语',v:'粤语'}] }],
        '3': [{ key: 'year', name: '年份', value: [{n:'全部',v:''},{n:'2026',v:'2026'},{n:'2025',v:'2025'},{n:'2024',v:'2024'},{n:'2023',v:'2023'},{n:'更早',v:'2022'}] }],
        '4': [{ key: 'year', name: '年份', value: [{n:'全部',v:''},{n:'2026',v:'2026'},{n:'2025',v:'2025'},{n:'2024',v:'2024'},{n:'2023',v:'2023'},{n:'更早',v:'2022'}] }],
        '88': [{ key: 'year', name: '年份', value: [{n:'全部',v:''},{n:'2026',v:'2026'},{n:'2025',v:'2025'},{n:'2024',v:'2024'},{n:'更早',v:'2023'}] }]
    },
    推荐: $js.toString(() => {
        var out = [];
        [1, 2].forEach(function (t) {
            var j = y5Call('/anonymous/video/list', { type1: String(t), pageNum: '1', pageSize: '12', sort: '1' });
            out = out.concat(y5ListToVods((j.data || {}).list || []));
        });
        // drpy2 对 js: 代码块丢弃返回值, 必须赋值给全局 VODS (原 return 写法会抛 SyntaxError)
        VODS = out;
    }),
    一级: $js.toString(() => {
        var p = { type1: String(MY_CATE), pageNum: String(MY_PAGE), pageSize: '24' };
        // drpy2 一级 js 代码块中的筛选变量是 MY_FL, 引擎未定义 fl
        var f = (typeof MY_FL === 'object' && MY_FL) ? MY_FL : {};
        if (f['class']) { p.v_class = f['class']; }
        if (f['year']) { p.year = f['year']; }
        if (f['area']) { p.area = f['area']; }
        if (f['lang']) { p.lang = f['lang']; }
        var j = y5Call('/anonymous/video/list', p);
        // drpy2 对 js: 代码块丢弃返回值, 必须赋值给全局 VODS
        VODS = y5ListToVods((j.data || {}).list || []);
    }),
    二级: $js.toString(() => {
        // 引擎会把 detailUrl 归一化成绝对 URL, 因此 input 可能是 https://host/148882 这种整条地址;
        // 取去掉 query 后的最后一段数字作为影片 id (不能取第一段, 否则会误取域名里的数字)
        var s = String(input == null ? '' : input).split('?')[0].split('#')[0];
        var m = s.match(/[0-9]+/g);
        var vid = (m && m.length) ? m[m.length - 1] : s;
        var j = y5Call('/anonymous/video/detail', { id: vid });
        var v = j.data || {};
        var eps = v.episodeList || [];
        // 本站取流接口按清晰度返回多档地址(蓝光1080/高清720/标清480),
        // 用第一集探测实际档位, 生成可切换线路; 探测失败则回退固定三档
        var RES = [{ r: 1080, n: '蓝光' }, { r: 720, n: '高清' }, { r: 480, n: '标清' }];
        var lines = [];
        if (eps.length) {
            var pl = [];
            try {
                var probe = y5Call('/anonymous/v2/video/episode/url', { clientType: '1', id: String(v.vodId), nid: String(eps[0].nid) });
                pl = ((probe.data || {}).list) || [];
            } catch (e) { pl = []; }
            RES.forEach(function (o) {
                for (var i = 0; i < pl.length; i++) {
                    if (Number(pl[i].resolution) === o.r && pl[i].url) { lines.push(o); break; }
                }
            });
        }
        if (!lines.length) { lines = RES; }
        // drpy2 二级 js 代码块的结果必须赋值给全局 VOD
        VOD = {
            vod_id: String(v.vodId),
            vod_name: v.vodName || '',
            vod_pic: v.vodPic || '',
            type_name: v.vodClass || '',
            vod_year: v.vodYear || '',
            vod_area: v.vodArea || '',
            vod_lang: v.vodLang || '',
            vod_director: v.vodDirector || '',
            vod_actor: v.vodActor || '',
            vod_remarks: (v.vodVersion || '') + ' ' + (v.vodScore || ''),
            vod_content: (v.vodBlurb || '').replace(/<[^>]*>/g, ''),
            // 引擎按 $$$ 拆分多线路(不是 &), 单线路时也保持同一分隔符
            vod_play_from: lines.map(function (x) { return x.n; }).join('$$$'),
            vod_play_url: lines.map(function (L) {
                return eps.map(function (e) {
                    return (e.name || '播放') + '$' + String(v.vodId) + '-' + String(e.nid) + '-' + L.r;
                }).join('#');
            }).join('$$$')
        };
    }),
    搜索: $js.toString(() => {
        var j = y5Call('/anonymous/video/searchByWord', { keyword: String(KEY), pageNum: '1', pageSize: '20' });
        // drpy2 对 js: 代码块丢弃返回值, 必须赋值给全局 VODS
        VODS = y5ListToVods(((j.data || {}).result || {}).list || []);
    })
};

// 引擎把 rule.filter 原样输出为 filters, 且字符串会被 ungzip 分支清空;
// 故用按分类分组的数组格式, 对象格式会被严格按标准解析的客户端丢弃
(function () {
    var names = { '1': '电影', '2': '电视剧', '3': '综艺', '4': '动漫', '88': '短剧' };
    var arr = [];
    Object.keys(rule.filter).forEach(function (k) {
        arr.push({ key: k, name: names[k] || k, value: rule.filter[k] });
    });
    rule.filter = arr; // 数组格式: 严格按标准解析的客户端也能拿到筛选项
})();

// drpy2 引擎以 eval("(function(){...})()") 的 IIFE 方式加载本文件(drpy2.min.js init 函数),
// 本文件的顶层函数只在包装作用域内可见; 而一级/二级/搜索/lazy 等 js: 代码块由引擎在包装外
// 的全局作用域执行, 必须把辅助函数挂到全局对象上才能被调用
var y5G = typeof globalThis !== 'undefined' ? globalThis : this;
y5G.y5Call = y5Call;
y5G.y5ListToVods = y5ListToVods;
