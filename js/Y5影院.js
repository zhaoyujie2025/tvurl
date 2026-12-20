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

var Y5_HOST = 'https://jysct15.com';
var Y5_API = Y5_HOST + '/api/mw-movie';
var Y5_KEY = 'cb808529bae6b6be45ecfab29a4889bc';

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

// ---------------- MD5 (输出16进制小写字符串) ----------------
function y5Md5Bytes(bytes) {
    var hexchr = '0123456789abcdef';
    function add32(a, b) { return (a + b) & 0xffffffff; }
    function cmn(q, a, b, x, s, t) {
        a = add32(add32(a, q), add32(x, t));
        return add32(((a << s) | (a >>> (32 - s))) | 0, b);
    }
    function ff(a, b, c, d, x, s, t) { return cmn((b & c) | (~b & d), a, b, x, s, t); }
    function gg(a, b, c, d, x, s, t) { return cmn((b & d) | (c & ~d), a, b, x, s, t); }
    function hh(a, b, c, d, x, s, t) { return cmn(b ^ c ^ d, a, b, x, s, t); }
    function ii(a, b, c, d, x, s, t) { return cmn(c ^ (b | ~d), a, b, x, s, t); }
    function cycle(x, k) {
        var a = x[0], b = x[1], c = x[2], d = x[3];
        a = ff(a,b,c,d,k[0],7,-680876936);   d = ff(d,a,b,c,k[1],12,-389564586);
        c = ff(c,d,a,b,k[2],17,606105819);   b = ff(b,c,d,a,k[3],22,-1044525330);
        a = ff(a,b,c,d,k[4],7,-176418897);   d = ff(d,a,b,c,k[5],12,1200080426);
        c = ff(c,d,a,b,k[6],17,-1473231341); b = ff(b,c,d,a,k[7],22,-45705983);
        a = ff(a,b,c,d,k[8],7,1770035416);   d = ff(d,a,b,c,k[9],12,-1958414417);
        c = ff(c,d,a,b,k[10],17,-42063);     b = ff(b,c,d,a,k[11],22,-1990404162);
        a = ff(a,b,c,d,k[12],7,1804603682);  d = ff(d,a,b,c,k[13],12,-40341101);
        c = ff(c,d,a,b,k[14],17,-1502002290);b = ff(b,c,d,a,k[15],22,1236535329);
        a = gg(a,b,c,d,k[1],5,-165796510);   d = gg(d,a,b,c,k[6],9,-1069501632);
        c = gg(c,d,a,b,k[11],14,643717713);  b = gg(b,c,d,a,k[0],20,-373897302);
        a = gg(a,b,c,d,k[5],5,-701558691);   d = gg(d,a,b,c,k[10],9,38016083);
        c = gg(c,d,a,b,k[15],14,-660478335); b = gg(b,c,d,a,k[4],20,-405537848);
        a = gg(a,b,c,d,k[9],5,568446438);    d = gg(d,a,b,c,k[14],9,-1019803690);
        c = gg(c,d,a,b,k[3],14,-187363961);  b = gg(b,c,d,a,k[8],20,1163531501);
        a = gg(a,b,c,d,k[13],5,-1444681467); d = gg(d,a,b,c,k[2],9,-51403784);
        c = gg(c,d,a,b,k[7],14,1735328473);  b = gg(b,c,d,a,k[12],20,-1926607734);
        a = hh(a,b,c,d,k[5],4,-378558);      d = hh(d,a,b,c,k[8],11,-2022574463);
        c = hh(c,d,a,b,k[11],16,1839030562); b = hh(b,c,d,a,k[14],23,-35309556);
        a = hh(a,b,c,d,k[1],4,-1530992060);  d = hh(d,a,b,c,k[4],11,1272893353);
        c = hh(c,d,a,b,k[7],16,-155497632);  b = hh(b,c,d,a,k[10],23,-1094730640);
        a = hh(a,b,c,d,k[13],4,681279174);   d = hh(d,a,b,c,k[0],11,-358537222);
        c = hh(c,d,a,b,k[3],16,-722521979);  b = hh(b,c,d,a,k[6],23,76029189);
        a = hh(a,b,c,d,k[9],4,-640364487);   d = hh(d,a,b,c,k[12],11,-421815835);
        c = hh(c,d,a,b,k[15],16,530742520);  b = hh(b,c,d,a,k[2],23,-995338651);
        a = ii(a,b,c,d,k[0],6,-198630844);   d = ii(d,a,b,c,k[7],10,1126891415);
        c = ii(c,d,a,b,k[14],15,-1416354905);b = ii(b,c,d,a,k[5],21,-57434055);
        a = ii(a,b,c,d,k[12],6,1700485571);  d = ii(d,a,b,c,k[3],10,-1894986606);
        c = ii(c,d,a,b,k[10],15,-1051523);   b = ii(b,c,d,a,k[1],21,-2054922799);
        a = ii(a,b,c,d,k[8],6,1873313359);   d = ii(d,a,b,c,k[15],10,-30611744);
        c = ii(c,d,a,b,k[6],15,-1560198380); b = ii(b,c,d,a,k[13],21,1309151649);
        a = ii(a,b,c,d,k[4],6,-145523070);   d = ii(d,a,b,c,k[11],10,-1120210379);
        c = ii(c,d,a,b,k[2],15,718787259);   b = ii(b,c,d,a,k[9],21,-343485551);
        x[0] = add32(a, x[0]); x[1] = add32(b, x[1]);
        x[2] = add32(c, x[2]); x[3] = add32(d, x[3]);
    }
    function blk(b) {
        var md = [], i;
        for (i = 0; i < 64; i++) { md[i >> 2] = (md[i >> 2] || 0) | (b[i] << ((i % 4) << 3)); }
        return md;
    }
    var st = [1732584193, -271733879, -1732584194, 271733878];
    var n = bytes.length, i;
    for (i = 64; i <= n; i += 64) { cycle(st, blk(bytes.slice(i - 64, i))); }
    var tail = bytes.slice(i - 64);
    var t2 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for (i = 0; i < tail.length; i++) { t2[i >> 2] = (t2[i >> 2] || 0) | (tail[i] << ((i % 4) << 3)); }
    t2[i >> 2] = (t2[i >> 2] || 0) | (0x80 << ((i % 4) << 3));
    if (i > 55) { cycle(st, t2); t2 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]; }
    t2[14] = n * 8;
    cycle(st, t2);
    var out = '';
    for (i = 0; i < 4; i++) {
        for (var j = 0; j < 4; j++) {
            out += hexchr.charAt((st[i] >> (j * 8 + 4)) & 0xf) + hexchr.charAt((st[i] >> (j * 8)) & 0xf);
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
        'User-Agent': 'Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36',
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
    class_name: '电影&电视剧&综艺&动漫&短剧',
    class_url: '1&2&3&4&88',
    filterable: 1,
    searchable: 1,
    quickSearch: 1,
    timeout: 8000,
    lazy: 'js:let ids=input.split("-");let j=y5Call("/anonymous/v2/video/episode/url",{clientType:"1",id:ids[0],nid:ids[1]});let arr=(j.data||{}).list||[];let u="";for(let i=0;i<arr.length;i++){if(arr[i].url){u=arr[i].url;break;}}input=u',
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
        return out;
    }),
    一级: $js.toString(() => {
        var p = { type1: String(MY_CATE), pageNum: String(MY_PAGE), pageSize: '24' };
        if (fl && fl['class']) { p.v_class = fl['class']; }
        if (fl && fl['year']) { p.year = fl['year']; }
        if (fl && fl['area']) { p.area = fl['area']; }
        if (fl && fl['lang']) { p.lang = fl['lang']; }
        var j = y5Call('/anonymous/video/list', p);
        return y5ListToVods((j.data || {}).list || []);
    }),
    二级: $js.toString(() => {
        var j = y5Call('/anonymous/video/detail', { id: String(input) });
        var v = j.data || {};
        var eps = v.episodeList || [];
        var items = [];
        eps.forEach(function (e) {
            items.push((e.name || '播放') + '$' + String(v.vodId) + '-' + String(e.nid));
        });
        return {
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
            vod_play_from: 'Y5线路',
            vod_play_url: items.join('#')
        };
    }),
    搜索: $js.toString(() => {
        var j = y5Call('/anonymous/video/searchByWord', { keyword: String(KEY), pageNum: '1', pageSize: '20' });
        return y5ListToVods(((j.data || {}).result || {}).list || []);
    })
};
