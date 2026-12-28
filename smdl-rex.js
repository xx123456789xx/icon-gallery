/**
 * SMDL 神秘猫源 Rex 版（ForwardWidget 模块）
 *
 * 数据来自 SMDL（Darklessing/catvod）上游站点中可转换的影视站：
 *   - 爱看 ikanbot [影视]：网页列表/搜索/详情，详情接口返回直链分集
 *   - 金牌 jinpai [影视]：匿名签名 API（sign = SHA1(MD5(参数+key+t))），
 *     本文件内含纯 JS 的 MD5/SHA1 实现，不依赖宿主 crypto
 *   - CMS 采集接口：SMDL 本身的 cms.list 是用户自填、默认为空，
 *     这里按 SMDL 内置 CMS 工厂的协议（ac=videolist/list/detail）实现，
 *     默认填一个示例采集站，可在全局参数里换成自己的接口地址
 *
 * v1.1.0 新增（同样拆自 SMDL index.js 对应站点）：
 *   - 热播 rebo [影视]：v.rbotv.cn 签名表单 API（sign=MD5(secret+timestamp)），
 *     列表/搜索/详情，播放经线路解析接口。未真机验证。
 *   - 懂片帝 dongpiandi [影视]：dongpiandi.ai HMAC-SHA256 签名 API，
 *     列表/搜索/详情，播放经 resolve 票据或 m3u8 直链。未真机验证。
 *   - 豆瓣推荐 douban [推荐]：豆瓣公开榜单/搜索接口（实测返回），
 *     只有榜单信息、没有播放地址，详情页会说明。
 *
 * v1.2.0 新增网盘站：
 *   - 木偶 muou / 玩偶 wogg [网盘]：站点列表/搜索/详情，详情提取
 *     网盘分享链接，模块内夸克/百度/115 驱动列文件、转存、取直链。
 *     需要在全局参数填对应网盘 Cookie，未真机验证。
 *
 * v1.3.34 探活诊断补强（播放逻辑不变）：描述首行带版本号，
 *   截图即可确认装的哪版；探活抛错时从 error.response/data/body
 *   捞响应体（宿主对 403 抛错时旧版只剩状态码、error_code 丢了），
 *   明细末尾附一次响应体；DLNA 诊断附 dlink 形态指纹（host、
 *   dstime 与本机时间差、sign/devuid/sekey 编码形态、uid 位数），
 *   不输出 sign/sekey/cookie 原值。
 * v1.3.30 百度探活403 排查：真机全头探活403、用户实测裸拉206。
 *   探活改四形态依次试原始 dlink（裸/只UA/UA+Referer/全头含
 *   cookie），每形态 Range bytes=0-0 手动跟重定向，状态链记进
 *   description（区分原始 dlink 与最终地址，查预跟随后 sign
 *   是否失效）；播放头选用最完整成功形态（全头优先，裸拉通
 *   则主线不带头），线路名带最优结果如探活206（裸）。
 * v1.3.29 百度 DLNA dlink 探活：返回前 Range bytes=0-0 带播放头
 *   请求 dlink（手动跟重定向），末跳状态码写进线路名
 *   （百度原画·探活206/探活403/探活失败）。dlink 编码核查：
 *   JSON 解析后原样透传，无整体 encodeURIComponent/decode，
 *   sign 的 %2F%2B%3D、devuid 的 %7C 不动，只末尾加 fragment。
 *   探活206 还播不了=Rex 播放器问题；403 sign error=dlink 被改坏。
 * v1.3.28 原画线 URL 加文件名 fragment：dlink 无扩展名 +
 *   octet-stream，Rex 起播探测认不出视频类型会判死线。百度/夸克
 *   原画线（含裸链、无探测跳过、小文件）URL 末尾加
 *   #<原文件名>（编码后扩展名可读），对比线 tag 前置保扩展名
 *   在末尾且 URL 不同；videoURL 同步，转码 m3u8 不加。
 * v1.3.27 百度诊断线：用户实测 dlink 裸拉可出数据（206），
 *   0KB/s 不是播放头问题。百度原画线组：①原画（预跟随重定向
 *   最终 baidupcs 地址 + customHeaders）②原画·裸链（只
 *   {name,url,videoURL}，无 customHeaders/playerType）③无探测
 *   跳过保留；同分享最小视频文件另给「原画·小文件」线。
 *   判定：裸链能播带头不能=customHeaders 格式被 Rex 解析坏；
 *   小文件能播大文件不能=非 SVIP 限速/起播超时；都不能=Rex
 *   播放器不跟 302（预跟随拿不到 Location 时诊断注明）。
 * v1.3.26 候选池与夸克 token 修复：真机试 8 条全失败
 *   （夸克 token HTTP 404 两条、百度目录 -21 六条），8 条截断
 *   把后面活链挡在外面。TG 候选全取（不再只取前 12 条条目），
 *   试错上限提到 20 条，交错/串行保持、成功即停、死链快速跳。
 *   夸克 token 公开现行实现走 drive-pc.quark.cn，旧 drive 域名
 *   404 时自动换域名重试；两域名都 404 判分享已失效/被取消，
 *   与提取码/Cookie 问题区分诊断。
 * v1.3.25 播放资源字段修正：Rex 播放链接结构为
 *   { videoURL, customHeaders }，所有 loadResource 返回资源
 *   同时带 url 与 videoURL（同值），customHeaders 不变
 *   （百度 netdisk UA+Referer+登录cookie；夸克 Referer+夸克UA+
 *   整段cookie含__puus；115 同理）。详情聚合与模块内分集
 *   两条路都带 videoURL。
 * v1.3.24 百度 DLNA dlink 播放头修正：取链已通（origin=dlna），
 *   卡播放头。百度原画 customHeaders 补登录 cookie（含 BDCLND），
 *   与 netdisk;P2SP UA + Referer pan.baidu.com/ 一起随 URL 返回
 *   （ForwardWidget 官方 VideoResource.customHeaders 字段）。
 *   同夸克给两条对比线：百度原画（带 skip-probe）/百度原画·
 *   无探测跳过（fragment 区分防去重），其余头相同。
 * v1.3.23 夸克原画 0KB/s 对比线：真机直链取到但 0 KB/s，疑
 *   播放头没带上或起播探测跳过头干扰。夸克给两条原画对比线
 *   （URL 加 fragment 防 Rex 去重）：「夸克原画」现有头（Referer
 *   pan.quark.cn/ + 夸克客户端 UA 与取链一致 + 整段 cookie 含
 *   __puus + Origin + skip-probe）；「夸克原画·无探测跳过」去掉
 *   X-Forward-Skip-Redirect-Probe，其余头相同。转码保底保留。
 *   候选排序优先普通大小 mp4（标题/文件名含 mp4、WEB-DL 加分，
 *   REMUX/杜比视界/60fps 降权），分享内挑文件同样优先适中
 *   大小 mp4，先验证带头能播再测 REMUX 大文件排除码率因素。
 *   详情聚合与模块内分集两条路 customHeaders 均透传不丢。
 * v1.3.22 候选容错 + 百度 DLNA 按用户完整方法修正：真机试 8 条
 *   全失败（夸克 HTTP 403/404/400、百度 errno=2/-21）。夸克预跟随
 *   重定向/转码线失败一律静默退回原直链，不拖垮候选，错误带阶段
 *   标签（token/目录/直取）；候选按网盘交错选最多 8 条、同网盘串行
 *   解析（防并行打接口触发风控）、不同网盘并行。百度 errno=2 多为
 *   新版 /s/ 短链旧 share/list 流程失效（公开实现 LeLeDownload 同
 *   结论），目录获取 errno=2 时改走 share/wxlist 拿 uk/shareid/
 *   seckey/文件列表。DLNA 修正：verify?surl=shorturl 取 randsk；
 *   uid 只走 mbd.baidu.com 用户信息接口（不再用 gettemplatevariable
 *   的 uk 冒充，取不到签名必错）；BDUSS 用 cookie 原文不解码签名；
 *   sekey/devuid 参数 URL 编码；dlink 播放头 netdisk UA + Referer
 *   不带 cookie；errno 诊断带 errmsg 原文。删 sharedownload 尝试
 *   （9019 死路）：DLNA 第一，失败直接回落转存转码，从不转存只 DLNA。
 * v1.3.21 夸克原画播不了（真机哪吒 REMUX mkv 直链出现点播
 *   失败）：夸克此前只有一条原画线、无转码保底（免转存直取
 *   成功就直接返回，file/v2/play 转码只在转存后才取）。修：
 *   播放头补 Origin: pan.quark.cn（公开实现夸克请求头形态）；
 *   原画直链返回前预跟随重定向拿最终 CDN 地址（同百度
 *   v1.3.14，防播放器重定向丢头）；免转存直取后带分享凭证
 *   试 file/v2/play 转码线作第二条保底（URL 不同不去重），
 *   REMUX/杜比视界 mkv 解不了时可换转码线。转存路径同样
 *   原画预跟随+转码线。未真机验证。
 * v1.3.20 详情聚合只出一条 -21 根因：分享去重键用链接问号前
 *   部分，share/init?surl=A 与 ?surl=B 被误判同一条，一条 TG
 *   消息 ## 分隔的多条百度分享只剩一条候选、无从跳下一条。
 *   去重键改 panShareKey（只剥提取码、保留 surl）；百度候选
 *   超时时钟改到串行真正开始解析时起算，不再创建时起算。
 * v1.3.19 详情聚合候选死链跳过：真机哪吒详情只出一条 -21
 *   幕后纪录片死链、DLNA 没机会试。TG 候选池扩到 12 条，标题
 *   匹配排序（纪录片/幕后/花絮降权、季数匹配加权），百度候选
 *   串行逐条试最多 8 条，-21 失效直接跳下一条直到出原画/转码
 *   线；全失败汇总每条失败短码。
 * v1.3.17 百度原画改走安卓 App DLNA 通道（用户实测非 SVIP 可用）：
 *   GET share/list?shareid&uk&fid&sekey=randsk&origin=dlna&devuid
 *   &clienttype=1&channel=android_12_zhao_bd-netdisk_1024266h
 *   &version=11.30.2&time=毫秒&rand=SHA1(SHA1(BDUSS)+uid+固定串
 *   +time+devuid+版本串)，netdisk;P2SP UA + 登录 cookie，errno=0
 *   的 list[0].dlink 即原画。play 顺序：DLNA 第一，失败回落
 *   sharedownload（SVIP 可用）→转存转码保底；从不转存只走
 *   DLNA+sharedownload。uid 先 gettemplatevariable 后用户信息接口。
 * v1.3.16 sharedownload errno=9019：真机三形态全 9019、bdstoken
 *   已拿到。9019=need verify（公开文档：BDUSS 无效/账号需验证，
 *   AList 百度分享下载还要求 SVIP BDUSS）。对齐公开可工作实现
 *   LeLeDownload 形态：clienttype=0、sign/timestamp/product/
 *   primaryid/uk 放表单 body（不放 query）、X-Requested-With 头、
 *   fid_list 数字数组；9019 时刷新 share/verify 拿新 randsk/
 *   BDCLND 重试一次。详情聚合百度候选串行解析防风控。仍 9019
 *   需用户网页端完成验证后刷新 Cookie（模块内无法自动过验证）。
 * v1.3.15 sharedownload 诊断：真机出现「百度原画·备用」说明
 *   sharedownload 没取到 dlink 回落 App 直链、另一条分享目录
 *   errno=-21。复查修：tplconfig surl 带 1/不带 1 两种形态、
 *   登录 cookie 与剥 BDUSS 会话两种 cookie 依次试；sharedownload
 *   增加第三种形态（clienttype=0、sekey 用 BDCLND 原值、不带
 *   type=nolimit，公开实现 ym-pan 形态）；verify 失败不再静默
 *   空 randsk、旧 BDCLND 不再污染新分享；回落资源名称带
 *   sharedownload 诊断（tplconfig/sharedownload errno、bdstoken
 *   有无，不带 cookie/sekey/sign 值）；errno=-21 明确提示分享
 *   已失效，详情候选一批失败继续试下一批。
 * v1.3.14 sharedownload 原画预跟随重定向：真机 app/system 两条
 *   同 URL 被 Rex 去重成一条仍 0KB/s。返回前用 Widget.http 带
 *   播放头 + Range: bytes=0-0、allow_redirects:false 请求 dlink
 *   拿 Location，跟到最终 CDN 地址再返回（头不变），拿不到
 *   Location 退回原 dlink；只留一条「百度原画」app 线。
 * v1.3.13 sharedownload 原画真机 0KB/s 黑屏（dlink 已拿到、
 *   播放器显示时长）：customHeaders 格式与官方文档一致，UA 补
 *   配方尾空格，两条原画线都加 skip-probe（签名链防起播探测
 *   不带头被拒判死），app/system 两播放器对比。未真机验证。
 * v1.3.12 百度原画改 sharedownload 明文 dlink（用户配方）：play 先
 *   现取 share/tplconfig 的 sign/timestamp（不缓存），再取
 *   gettemplatevariable 的 bdstoken（拿不到传空串），POST
 *   api/sharedownload（clienttype=12，失败试 0+primaryid/uk/
 *   product=share；extra.sekey 为 randsk 解码值）拿明文 dlink
 *   直接播（netdisk;P2SP UA + 登录 Cookie + pan.baidu.com
 *   Referer），不转存、不用代理。失败才回落转存+mediainfo
 *   转码线；转存原画变体 A/B 已删，分享 App 直链只留一条最后
 *   兜底。从不转存只走 sharedownload。未真机验证。
 * v1.3.11 百度原画多变体线（真机转码能播、原画黑屏，用户要原画）：
 *   公开形态对照：OpenList/CatVod 原画靠 pan.baidu.com/netdisk UA
 *   直链或本地代理转发；ForwardWidget 无本地代理能力（官方文档只有
 *   customHeaders/playerType/skip-probe）。官方文档还提醒 skip-probe
 *   不该给普通 mp4/稳定直链加。现给原画变体逐条试：转存后
 *   filemetas dlink（自有文件，公开实现真机可用）A/B 两条、分享
 *   App 直链 A（无 skip-probe）/B（netdisk UA）/C（aria2 UA、无
 *   Cookie/Referer，公开实测非浏览器 UA 返回 206）/D（系统播放器）。
 *   转码线仍排前面保底，原画变体在后。未真机验证。
 * v1.3.10 百度转码线不出现修复（真机详情只有原画一条且黑屏）：
 *   share/streaming 同系公开实现实际只有 M3U8_FLV_264_480 一档，
 *   AUTO_720/480 是自有文件 mediainfo 的档位，分享场景验证不过，
 *   所以转码线没列出来。改：百度默认（不转存优先/允许转存兜底）
 *   先转存取 mediainfo 转码线（超清/高清/标清）排前面，原画
 *   直链保留在后——百度是例外，会占自己网盘空间；从不转存仍只
 *   直取（share/streaming 补 FLV_264_480/AUTO_360 逐档验证 +
 *   App 原画直链），不偷偷转存。未真机验证。
 * v1.3.8 修百度直链播不了（真机已出 TG·百度 4K 资源但点播失败）：
 *   百度 pcs 大文件直链认 User-Agent: pan.baidu.com（或 netdisk）+
 *   BDUSS，之前带的是 App 串 netdisk;P2SP;...；现给百度资源两条线
 *   （pan.baidu.com 主线 + netdisk 备用线，Cookie 只留 BDUSS/STOKEN），
 *   夸克/115 补 Referer，三家都加跳过起播重定向探测头并指定
 *   playerType:"app"（4K 高码多为 MKV/HEVC，系统播放器可能解不了）。
 *   customHeaders/playerType 为 ForwardWidget 官方规范字段。
 * v1.3.7 修 Rex 无 setTimeout（真机报错 Can't find variable:
 *   setTimeout）：全部定时器用法加存在性守卫；无定时器时详情聚合
 *   改 TG 先行、木偶/玩偶晚到不等，TG搜服务器与直连并行竞速，
 *   转存轮询改立即有限重试。Widget.http 无 timeout 参数（官方文档）。
 * v1.3.6 详情聚合片名兜底（多字段→最近搜索词→tmdbId 查中文名）+
 *   可见占位资源（报错会被 Rex 聚合吞掉）+ TG 优先不被木偶挂起拖垮。
 * v1.3.5 网盘不转存直取优先：夸克把分享凭证（pwd_id/stoken/fids/
 *   fids_token）直接交给 file/download 换直链（公开实现 YunX 等的
 *   免转存取链，个别分享类型服务端仍要求转存则回退）；百度保持
 *   App 分享直链优先、转存兜底；115 本来就不转存。全局参数新增
 *   「转存模式」：不转存优先（默认）/允许转存兜底/从不转存。
 *   无真实 Cookie，直取链路未真机验证。
 * v1.3.4 TG搜换用户提供的服务器 tgsou.lmentor.dpdns.org（参数可改，
 *   服务器优先、8 秒超时/失败自动直连频道兜底），预置 TG 频道换成
 *   baidyunpan 等 8 个百度/UC/123 网盘频道，UC/123 链接能列出提示。
 * v1.3.3 详情页资源：Rex/Forward 详情页按 TMDB 上下文聚合各模块
 *   loadResource（params 带 title/seriesName/tmdbId/type/season/episode），
 *   之前只处理自家 smdl:// 播放 link，详情页聚合时返回空，所以播放资源
 *   里没有木偶/玩偶/TG。现在按片名并行搜这三站，网盘链接经驱动解析
 *   成直链返回；没填 Cookie/站点被拦时抛可读原因，不再静默。
 *
 * SMDL 其余站点未包含：瓜子/橘枳/皮库/小鹿/小鸡/咕噜等是加密 App
 * 协议（RSA/ECDH/AES/protobuf 会话），纯 JS 复刻成本高且未验证；
 * Bili 播放是 DASH 音视频分离需本地代理合并；直播需本地代理转封装；
 * UC/阿里/123 等网盘链接暂只提示不支持。
 *
 * 仅供个人实测学习，请勿公开分发或商用。
 */

WidgetMetadata = {
  id: "catvod.smdl.rex",
  title: "SMDL 神秘猫源",
  description: "SMDL Rex 版：爱看 / 金牌 / 热播 / 懂片帝 / 豆瓣推荐 / CMS 采集 / 木偶 / 玩偶（网盘），点进模块可设置全局参数和网盘 Cookie。仅供个人实测。",
  author: "Darklessing (SMDL) / Rex 转换",
  site: "https://github.com/Darklessing/catvod",
  version: "1.3.70",
  requiredVersion: "0.0.1",
  detailCacheDuration: 60,
  globalParams: [
    {
      name: "qualityLabel",
      title: "清晰度标签",
      type: "input",
      description: "留空自动选线路；填了会优先选名称含此标签的线路/清晰度，如 4K、1080P、HD（对 CMS 线路名和金牌清晰度生效）",
      value: "",
      placeholders: [
        { title: "自动", value: "" },
        { title: "4K", value: "4K" },
        { title: "1080P", value: "1080P" },
        { title: "HD", value: "HD" },
      ],
    },
    {
      name: "manualDomain",
      title: "手动域名（爱看）",
      type: "input",
      description: "留空自动使用 www1.ikanbot.com；爱看域名被墙时填备用域名，如 https://www.ikanbot.com",
      value: "",
      placeholders: [
        { title: "自动获取", value: "" },
        { title: "www.ikanbot.com", value: "https://www.ikanbot.com" },
      ],
    },
    {
      name: "customCmsApi",
      title: "自定义 CMS 接口",
      type: "input",
      description: "留空用内置示例采集站；填自己的苹果 CMS 采集接口地址，如 https://example.com/api.php/provide/vod/",
      value: "",
      placeholders: [
        { title: "内置示例采集站", value: "" },
        { title: "百度资源示例", value: "https://api.apibdzy.com/api.php/provide/vod/" },
      ],
    },
    {
      name: "defaultSite",
      title: "默认站点",
      type: "enumeration",
      description: "「默认站点」列表模块和关闭聚合搜索时使用的站点",
      value: "ikanbot",
      enumOptions: [
        { title: "爱看 [影视]", value: "ikanbot" },
        { title: "金牌 [影视]", value: "jinpai" },
        { title: "热播 [影视]", value: "rebo" },
        { title: "懂片帝 [影视]", value: "dongpiandi" },
        { title: "豆瓣推荐", value: "douban" },
        { title: "CMS 采集", value: "cms" },
        { title: "木偶 [网盘]", value: "muou" },
        { title: "玩偶 [网盘]", value: "wogg" },
        { title: "TG搜 [网盘]", value: "tgsou" },
        { title: "TG频道 [网盘]", value: "tgchannel" },
      ],
    },
    {
      name: "aggregateSearch",
      title: "是否启用聚合搜索",
      type: "enumeration",
      description: "启用时搜索同时查爱看、金牌、热播、懂片帝、豆瓣、CMS、木偶、玩偶、TG搜并合并结果；关闭时只查默认站点",
      value: "enable",
      enumOptions: [
        { title: "启用", value: "enable" },
        { title: "关闭", value: "disable" },
      ],
    },
    {
      name: "prefetchCount",
      title: "详情页预取播放数量",
      type: "enumeration",
      description: "金牌详情页预先解析前几集播放地址（其余集点播时再解析）；爱看/CMS 是直链不受影响",
      value: "3",
      enumOptions: [
        { title: "不预取", value: "0" },
        { title: "1 个", value: "1" },
        { title: "3 个", value: "3" },
        { title: "5 个", value: "5" },
        { title: "10 个", value: "10" },
      ],
    },
    {
      name: "quarkCookie",
      title: "夸克 Cookie",
      type: "input",
      description: "木偶/玩偶播夸克链接要用。浏览器登录 pan.quark.cn 后复制整段 Cookie（要含 __puus）粘进来；不填则夸克分集列不出来",
      value: "",
      placeholders: [{ title: "未填写", value: "" }],
    },
    {
      name: "baiduCookie",
      title: "百度 Cookie",
      type: "input",
      description: "木偶/玩偶播百度链接要用。浏览器登录 pan.baidu.com 后复制整段 Cookie（要含 BDUSS）粘进来；不填则百度分集列不出来",
      value: "",
      placeholders: [{ title: "未填写", value: "" }],
    },
    {
      name: "pan115Cookie",
      title: "115 Cookie",
      type: "input",
      description: "木偶/玩偶播 115 链接要用。浏览器登录 115.com 后复制整段 Cookie（要含 UID/CID/SEID）粘进来；不填则 115 分集列不出来",
      value: "",
      placeholders: [{ title: "未填写", value: "" }],
    },
    {
      name: "transferMode",
      title: "转存模式",
      type: "enumeration",
      description: "网盘播放要不要先转存到自己网盘。不转存优先：夸克先直取、百度先 DLNA 通道拿原画直链（115 本来就不转存），失败才转存兜底；允许转存兜底：夸克转存优先（旧方式，能拿转码线路），百度仍先 DLNA 原画，失败再转存；从不转存：只直取，直取不了就明确提示，不偷偷转存",
      value: "directFirst",
      enumOptions: [
        { title: "不转存优先", value: "directFirst" },
        { title: "允许转存兜底", value: "allowTransfer" },
        { title: "从不转存", value: "neverTransfer" },
      ],
    },
    {
      name: "tgChannels",
      title: "TG 频道",
      type: "input",
      description: "填你自己的 TG 频道用户名（t.me/ 后面那串，如 baidyunpan），多个用逗号或空格分开，最多取前 10 个；也可直接粘 https://t.me/频道名 或 @频道名。留空用预置频道。填了之后：TG频道入口选「我的频道」会合并拉这些频道的最新资源，TG搜和聚合搜索也优先搜这些频道",
      value: "",
      placeholders: [
        { title: "预置频道", value: "" },
        { title: "示例：两个频道", value: "baidyunpan,ucquark" },
        { title: "示例：粘链接", value: "https://t.me/baidyunpan" },
      ],
    },
    {
      name: "tgsouServer",
      title: "TG搜服务器地址",
      type: "input",
      description: "TG搜聚合搜索服务器，留空用默认 https://tgsou.lmentor.dpdns.org；服务器打不开或没结果时自动直连 TG 频道兜底搜索",
      value: "",
      placeholders: [
        { title: "默认服务器", value: "" },
        { title: "tgsou.lmentor.dpdns.org", value: "https://tgsou.lmentor.dpdns.org" },
      ],
    },
  ],
  modules: [
    {
      id: "loadDefaultList",
      title: "默认站点",
      description: "按全局参数「默认站点」拉列表",
      functionName: "loadDefaultList",
      cacheDuration: 1800,
      params: [{ name: "page", title: "页码", type: "page" }],
    },
    {
      id: "loadIkanbotList",
      title: "爱看 [影视]",
      description: "爱看机器人热门列表",
      functionName: "loadIkanbotList",
      cacheDuration: 1800,
      params: [
        {
          name: "category",
          title: "分类",
          type: "enumeration",
          value: "movie",
          enumOptions: [
            { title: "电影", value: "movie" },
            { title: "剧集", value: "tv" },
            { title: "短剧", value: "short" },
          ],
        },
        { name: "page", title: "页码", type: "page" },
      ],
    },
    {
      id: "loadJinpaiList",
      title: "金牌 [影视]",
      description: "金牌影视（签名 API，未在真机验证）",
      functionName: "loadJinpaiList",
      cacheDuration: 1800,
      params: [
        {
          name: "category",
          title: "分类",
          type: "enumeration",
          value: "home",
          enumOptions: [
            { title: "首页推荐", value: "home" },
            { title: "分类 1", value: "1" },
            { title: "分类 2", value: "2" },
            { title: "分类 3", value: "3" },
            { title: "分类 4", value: "4" },
          ],
        },
        { name: "page", title: "页码", type: "page" },
      ],
    },
    {
      id: "loadCmsList",
      title: "CMS 采集",
      description: "苹果 CMS 采集接口最新列表，接口地址在全局参数里改",
      functionName: "loadCmsList",
      cacheDuration: 1800,
      params: [
        {
          name: "category",
          title: "分类",
          type: "enumeration",
          value: "",
          enumOptions: [
            { title: "全部最新", value: "" },
            { title: "电影", value: "1" },
            { title: "电视剧", value: "2" },
            { title: "综艺", value: "3" },
            { title: "动漫", value: "4" },
          ],
        },
        { name: "page", title: "页码", type: "page" },
      ],
    },
    {
      id: "loadReboList",
      title: "热播 [影视]",
      description: "热播推荐列表（签名 API，未在真机验证）",
      functionName: "loadReboList",
      cacheDuration: 1800,
      params: [{ name: "page", title: "页码", type: "page" }],
    },
    {
      id: "loadDongpiandiList",
      title: "懂片帝 [影视]",
      description: "懂片帝目录（HMAC 签名 API，未在真机验证）",
      functionName: "loadDongpiandiList",
      cacheDuration: 1800,
      params: [
        {
          name: "category",
          title: "分类",
          type: "enumeration",
          value: "",
          enumOptions: [
            { title: "全部", value: "" },
            { title: "电影", value: "movie" },
            { title: "剧集", value: "series" },
            { title: "短剧", value: "short_drama" },
            { title: "动漫", value: "anime" },
            { title: "综艺", value: "variety" },
            { title: "纪录片", value: "documentary" },
          ],
        },
        { name: "page", title: "页码", type: "page" },
      ],
    },
    {
      id: "loadDoubanList",
      title: "豆瓣推荐",
      description: "豆瓣热门榜单（只有信息，无播放地址）",
      functionName: "loadDoubanList",
      cacheDuration: 3600,
      params: [
        {
          name: "category",
          title: "分类",
          type: "enumeration",
          value: "movie",
          enumOptions: [
            { title: "热门电影", value: "movie" },
            { title: "热门剧集", value: "tv" },
          ],
        },
        { name: "page", title: "页码", type: "page" },
      ],
    },
    {
      id: "loadMuouList",
      title: "木偶 [网盘]",
      description: "木偶网盘站列表，播放需在全局参数填网盘 Cookie（未真机验证）",
      functionName: "loadMuouList",
      cacheDuration: 1800,
      params: [
        {
          name: "category",
          title: "分类",
          type: "enumeration",
          value: "1",
          enumOptions: [
            { title: "电影", value: "1" },
            { title: "电视剧", value: "2" },
            { title: "综艺", value: "3" },
            { title: "动漫", value: "4" },
          ],
        },
        { name: "page", title: "页码", type: "page" },
      ],
    },
    {
      id: "loadWoggList",
      title: "玩偶 [网盘]",
      description: "玩偶网盘站列表，播放需在全局参数填网盘 Cookie（未真机验证）",
      functionName: "loadWoggList",
      cacheDuration: 1800,
      params: [
        {
          name: "category",
          title: "分类",
          type: "enumeration",
          value: "1",
          enumOptions: [
            { title: "电影", value: "1" },
            { title: "电视剧", value: "2" },
            { title: "综艺", value: "3" },
            { title: "动漫", value: "4" },
          ],
        },
        { name: "page", title: "页码", type: "page" },
      ],
    },
    {
      id: "loadTgsouList",
      title: "TG搜 [网盘]",
      description: "TG 频道聚合搜索网盘资源，播放需在全局参数填网盘 Cookie（未真机验证）",
      functionName: "loadTgsouList",
      cacheDuration: 1800,
      params: [
        {
          name: "category",
          title: "分类",
          type: "enumeration",
          value: "电影",
          enumOptions: [
            { title: "电影", value: "电影" },
            { title: "电视剧", value: "电视剧" },
            { title: "动漫", value: "动漫" },
            { title: "综艺", value: "综艺" },
            { title: "4K", value: "4K" },
          ],
        },
        { name: "page", title: "页码", type: "page" },
      ],
    },
    {
      id: "loadTgChannelList",
      title: "TG频道 [网盘]",
      description: "TG 公开频道最新网盘资源；选「我的频道」用全局参数「TG 频道」里填的频道（没填则合并预置 8 个频道），播放需填网盘 Cookie（未真机验证）",
      functionName: "loadTgChannelList",
      cacheDuration: 1800,
      params: [
        {
          name: "category",
          title: "频道",
          type: "enumeration",
          value: "__custom__",
          enumOptions: [
            { title: "我的频道（参数里填的）", value: "__custom__" },
            { title: "baidyunpan", value: "baidyunpan" },
            { title: "bdwpzhpd", value: "bdwpzhpd" },
            { title: "Baidu_Netdisk", value: "Baidu_Netdisk" },
            { title: "yunpanuc", value: "yunpanuc" },
            { title: "yun123pan", value: "yun123pan" },
            { title: "yp123pan", value: "yp123pan" },
            { title: "ucquark", value: "ucquark" },
            { title: "Panzi88com", value: "Panzi88com" },
          ],
        },
        { name: "page", title: "页码", type: "page" },
      ],
    },
    {
      id: "loadResource",
      title: "加载资源",
      functionName: "loadResource",
      type: "stream",
      cacheDuration: 0,
      params: [],
    },
  ],
  search: {
    title: "SMDL 搜索",
    functionName: "search",
    params: [
      {
        name: "keyword",
        title: "搜索关键词",
        type: "input",
        description: "输入片名搜索",
        placeholders: [
          { title: "流浪地球", value: "流浪地球" },
          { title: "庆余年", value: "庆余年" },
        ],
      },
    ],
  },
};

/* ---------------- 通用工具 ---------------- */

var SMDL_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.6478.61 Safari/537.36";
var SMDL_SETTINGS_KEY = "smdl-rex-settings";
var SMDL_DEFAULT_CMS_API = "https://api.apibdzy.com/api.php/provide/vod/";

function smdlStr(v) {
  return v == null ? "" : String(v);
}

function smdlParseData(response) {
  var data = response ? response.data : null;
  if (typeof data === "string") {
    var text = data.trim();
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch (e) {
      return data;
    }
  }
  return data;
}

function smdlStripTags(html) {
  return smdlStr(html)
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
}

function smdlNormalizeBase(url, fallback) {
  var u = smdlStr(url).trim();
  if (!u) return fallback;
  if (!/^https?:\/\//i.test(u)) u = "https://" + u;
  return u.replace(/\/+$/, "");
}

/* 全局参数：handler 的 params 里带 globalParams，存一份到 storage，
   因为 loadDetail 只拿到 link 字符串，拿不到全局参数。 */
function smdlSaveSettings(params) {
  if (!params || typeof params !== "object") return;
  var keys = ["qualityLabel", "manualDomain", "customCmsApi", "defaultSite", "aggregateSearch", "prefetchCount", "quarkCookie", "baiduCookie", "pan115Cookie", "transferMode", "tgChannels", "tgsouServer"];
  /* v1.3.46 合并保存：旧版整包覆盖，详情页 params 带空字符串
     默认值时会把已填的 Cookie 冲成空。空值不覆盖已有存档。 */
  var picked = {};
  try {
    if (typeof Widget !== "undefined" && Widget.storage && typeof Widget.storage.get === "function") {
      var raw0 = Widget.storage.get(SMDL_SETTINGS_KEY);
      if (raw0) picked = typeof raw0 === "string" ? JSON.parse(raw0) : raw0;
    }
  } catch (e) { picked = {}; }
  var has = false;
  for (var i = 0; i < keys.length; i++) {
    if (params[keys[i]] != null && smdlStr(params[keys[i]]).trim() !== "") {
      picked[keys[i]] = smdlStr(params[keys[i]]);
      has = true;
    }
  }
  if (!has) return;
  try {
    if (typeof Widget !== "undefined" && Widget.storage && typeof Widget.storage.set === "function") {
      Widget.storage.set(SMDL_SETTINGS_KEY, JSON.stringify(picked));
    }
  } catch (e) {}
}

function smdlSettings(params) {
  var s = {
    qualityLabel: "",
    manualDomain: "",
    customCmsApi: "",
    defaultSite: "ikanbot",
    aggregateSearch: "enable",
    prefetchCount: "3",
    quarkCookie: "",
    baiduCookie: "",
    pan115Cookie: "",
    transferMode: "directFirst",
    tgChannels: "",
    tgsouServer: "",
  };
  try {
    if (typeof Widget !== "undefined" && Widget.storage && typeof Widget.storage.get === "function") {
      var raw = Widget.storage.get(SMDL_SETTINGS_KEY);
      if (raw) {
        var saved = typeof raw === "string" ? JSON.parse(raw) : raw;
        for (var k in saved) s[k] = smdlStr(saved[k]);
      }
    }
  } catch (e) {}
  if (params && typeof params === "object") {
    var keys = ["qualityLabel", "manualDomain", "customCmsApi", "defaultSite", "aggregateSearch", "prefetchCount", "quarkCookie", "baiduCookie", "pan115Cookie", "transferMode", "tgChannels", "tgsouServer"];
    for (var i = 0; i < keys.length; i++) {
      if (params[keys[i]] != null && smdlStr(params[keys[i]]).trim() !== "") s[keys[i]] = smdlStr(params[keys[i]]);
    }
  }
  return s;
}

function smdlPeoples(actor, director) {
  var out = [];
  var seen = {};
  function add(names, role) {
    smdlStr(names)
      .split(/[,，、\/]/)
      .forEach(function (n) {
        n = n.trim();
        if (n && !seen[n] && out.length < 12) {
          seen[n] = 1;
          out.push({ id: n, title: n, role: role });
        }
      });
  }
  add(director, "导演");
  add(actor, "主演");
  return out;
}

function smdlEpisodeItems(episodes, idPrefix) {
  return episodes.map(function (ep, idx) {
    var item = {
      id: idPrefix + "-" + (idx + 1),
      type: "url",
      title: ep.name || "第" + (idx + 1) + "集",
      episode: idx + 1,
      link: ep.link || ep.url || "",
    };
    if (ep.url) item.videoUrl = ep.url;
    return item;
  });
}

/* 按清晰度标签选线路：标签命中线路名优先，其次 m3u8 线路，最后第一条 */
function smdlPickLine(lines, qualityLabel) {
  if (!lines.length) return null;
  var label = smdlStr(qualityLabel).trim().toLowerCase();
  if (label) {
    for (var i = 0; i < lines.length; i++) {
      if (smdlStr(lines[i].name).toLowerCase().indexOf(label) >= 0) return lines[i];
    }
  }
  for (var j = 0; j < lines.length; j++) {
    var eps = lines[j].episodes || [];
    if (/m3u8/i.test(lines[j].name) || (eps[0] && /\.m3u8(\?|$)/i.test(eps[0].url || ""))) return lines[j];
  }
  return lines[0];
}

/* ---------------- 纯 JS MD5 / SHA1（金牌签名用） ---------------- */

function smdlUtf8Bytes(str) {
  var bytes = [];
  var s = unescape(encodeURIComponent(smdlStr(str)));
  for (var i = 0; i < s.length; i++) bytes.push(s.charCodeAt(i) & 0xff);
  return bytes;
}

function smdlMd5(input) {
  var bytes = smdlUtf8Bytes(input);
  var origLen = bytes.length;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  var bitLenLo = (origLen << 3) >>> 0;
  var bitLenHi = Math.floor(origLen / 0x20000000) >>> 0;
  for (var i = 0; i < 4; i++) bytes.push((bitLenLo >>> (8 * i)) & 0xff);
  for (var j = 0; j < 4; j++) bytes.push((bitLenHi >>> (8 * j)) & 0xff);

  var S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
  ];
  var K = [];
  for (var n = 0; n < 64; n++) K[n] = Math.floor(Math.abs(Math.sin(n + 1)) * 4294967296) >>> 0;

  var a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  function rotl(x, c) { return ((x << c) | (x >>> (32 - c))) >>> 0; }

  for (var block = 0; block < bytes.length; block += 64) {
    var M = [];
    for (var w = 0; w < 16; w++) {
      var o = block + w * 4;
      M[w] = (bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24)) >>> 0;
    }
    var A = a0, B = b0, C = c0, D = d0;
    for (var t = 0; t < 64; t++) {
      var F, g;
      if (t < 16) { F = (B & C) | (~B & D); g = t; }
      else if (t < 32) { F = (D & B) | (~D & C); g = (5 * t + 1) % 16; }
      else if (t < 48) { F = B ^ C ^ D; g = (3 * t + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * t) % 16; }
      F = (F + A + K[t] + M[g]) >>> 0;
      A = D; D = C; C = B;
      B = (B + rotl(F, S[t])) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  function hexLE(x) {
    var out = "";
    for (var i = 0; i < 4; i++) out += ("0" + ((x >>> (8 * i)) & 0xff).toString(16)).slice(-2);
    return out;
  }
  return hexLE(a0) + hexLE(b0) + hexLE(c0) + hexLE(d0);
}

function smdlSha1(input) {
  var bytes = smdlUtf8Bytes(input);
  var origLen = bytes.length;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  var bitLenHi = Math.floor(origLen / 0x20000000) >>> 0;
  var bitLenLo = (origLen << 3) >>> 0;
  for (var i = 3; i >= 0; i--) bytes.push((bitLenHi >>> (8 * i)) & 0xff);
  for (var j = 3; j >= 0; j--) bytes.push((bitLenLo >>> (8 * j)) & 0xff);

  var h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  function rotl(x, c) { return ((x << c) | (x >>> (32 - c))) >>> 0; }

  for (var block = 0; block < bytes.length; block += 64) {
    var W = [];
    for (var w = 0; w < 16; w++) {
      var o = block + w * 4;
      W[w] = ((bytes[o] << 24) | (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3]) >>> 0;
    }
    for (var t = 16; t < 80; t++) W[t] = rotl(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1);
    var A = h0, B = h1, C = h2, D = h3, E = h4;
    for (var s = 0; s < 80; s++) {
      var F, K;
      if (s < 20) { F = (B & C) | (~B & D); K = 0x5a827999; }
      else if (s < 40) { F = B ^ C ^ D; K = 0x6ed9eba1; }
      else if (s < 60) { F = (B & C) | (B & D) | (C & D); K = 0x8f1bbcdc; }
      else { F = B ^ C ^ D; K = 0xca62c1d6; }
      var tmp = (rotl(A, 5) + F + E + K + W[s]) >>> 0;
      E = D; D = C; C = rotl(B, 30); B = A; A = tmp;
    }
    h0 = (h0 + A) >>> 0; h1 = (h1 + B) >>> 0; h2 = (h2 + C) >>> 0; h3 = (h3 + D) >>> 0; h4 = (h4 + E) >>> 0;
  }
  function hex(x) { return ("00000000" + x.toString(16)).slice(-8); }
  return hex(h0) + hex(h1) + hex(h2) + hex(h3) + hex(h4);
}

/* ---------------- 爱看 ikanbot ---------------- */

function ikanbotBase(settings) {
  return smdlNormalizeBase(settings.manualDomain, "https://www1.ikanbot.com");
}

function ikanbotHeaders(base) {
  return {
    "User-Agent": SMDL_UA,
    Referer: base + "/",
    Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
  };
}

function ikanbotAttr(tag, attr) {
  var m = new RegExp(attr + '="([^"]+)"').exec(tag || "");
  return m ? m[1] : "";
}

function ikanbotParseList(html, genreTitle) {
  var items = [];
  var seen = {};
  var re = /<a[^>]+href="\/play\/([^"]+)"[^>]*>[\s\S]*?(<img[^>]+>)[\s\S]*?<p[^>]*>([^<]+)<\/p>/g;
  var m;
  while ((m = re.exec(html)) !== null) {
    var id = m[1];
    if (seen[id]) continue;
    seen[id] = 1;
    var pic = ikanbotAttr(m[2], "data-src") || ikanbotAttr(m[2], "src");
    items.push({
      id: "ikanbot-" + id,
      type: "url",
      title: smdlStripTags(m[3]),
      coverUrl: pic,
      posterPath: pic,
      genreTitle: genreTitle,
      link: "smdl://ikanbot/" + id,
    });
  }
  return items;
}

async function ikanbotList(settings, category, page) {
  var base = ikanbotBase(settings);
  var cat = category || "movie";
  var url;
  if (cat === "short") {
    url = page > 1 ? base + "/category/?p=" + page : base + "/category/";
  } else {
    var hot = encodeURIComponent("热门");
    url =
      page > 1
        ? base + "/hot/index-" + cat + "-" + hot + "-p-" + page + ".html"
        : base + "/hot/index-" + cat + "-" + hot + ".html";
  }
  var resp = await Widget.http.get(url, { headers: ikanbotHeaders(base) });
  var html = smdlStr(smdlParseData(resp));
  var genre = "爱看·" + (cat === "tv" ? "剧集" : cat === "short" ? "短剧" : "电影");
  var items = ikanbotParseList(html, genre);
  items.forEach(function (it) {
    it.mediaType = cat === "movie" ? "movie" : "tv";
  });
  return items;
}

async function ikanbotSearch(settings, keyword) {
  var base = ikanbotBase(settings);
  var url = base + "/search?q=" + encodeURIComponent(keyword);
  var resp = await Widget.http.get(url, { headers: ikanbotHeaders(base) });
  var html = smdlStr(smdlParseData(resp));
  var items = [];
  var seen = {};
  var re = /<a[^>]+href="\/play\/([^"]+)"[^>]*>[\s\S]*?(<img[^>]+>)[\s\S]*?(?:<h5|<p)[^>]*>([\s\S]*?)<\/(?:h5|p)>/g;
  var m;
  while ((m = re.exec(html)) !== null) {
    var id = m[1];
    if (seen[id]) continue;
    seen[id] = 1;
    var pic = ikanbotAttr(m[2], "data-src") || ikanbotAttr(m[2], "src");
    var title = smdlStripTags(m[3]);
    if (!title) continue;
    items.push({
      id: "ikanbot-" + id,
      type: "url",
      title: title,
      coverUrl: pic,
      posterPath: pic,
      genreTitle: "爱看",
      link: "smdl://ikanbot/" + id,
    });
  }
  if (!items.length) {
    var re2 = /class="media"[\s\S]*?<a[^>]+href="\/play\/([^"]+)"[^>]*>[\s\S]*?(<img[^>]+>)[\s\S]*?<h5[^>]*>\s*<a[^>]*>([^<]+)<\/a>/g;
    while ((m = re2.exec(html)) !== null) {
      if (seen[m[1]]) continue;
      seen[m[1]] = 1;
      var pic2 = ikanbotAttr(m[2], "data-src") || ikanbotAttr(m[2], "src");
      items.push({
        id: "ikanbot-" + m[1],
        type: "url",
        title: smdlStripTags(m[3]),
        coverUrl: pic2,
        posterPath: pic2,
        genreTitle: "爱看",
        link: "smdl://ikanbot/" + m[1],
      });
    }
  }
  return items;
}

/* 上游 mAn：由 current_id 末 4 位数字从 e_token 里切片拼 token */
function ikanbotToken(currentId, eToken) {
  try {
    var id = smdlStr(currentId);
    var token = smdlStr(eToken);
    if (id.length < 4) return "";
    var tail = id.substring(id.length - 4);
    var out = "";
    for (var i = 0; i < tail.length; i++) {
      var digit = parseInt(tail.charAt(i), 10);
      if (isNaN(digit)) return "";
      var x = (digit % 3) + 1;
      if (token.length <= x) {
        token = "";
        continue;
      }
      var end = Math.min(x + 8, token.length);
      out += token.substring(x, end);
      token = token.substring(end);
    }
    return out;
  } catch (e) {
    return "";
  }
}

function ikanbotField(html, id) {
  var re = new RegExp('<[^>]+id="' + id + '"[^>]*>|<[^>]*id="' + id + '"[^>]+>');
  var m = re.exec(html);
  return m ? ikanbotAttr(m[0], "value") : "";
}

async function ikanbotDetail(settings, vodId) {
  var base = ikanbotBase(settings);
  var resp = await Widget.http.get(base + "/play/" + vodId, { headers: ikanbotHeaders(base) });
  var html = smdlStr(smdlParseData(resp));
  var currentId = ikanbotField(html, "current_id");
  var eToken = ikanbotField(html, "e_token");
  var mtype = ikanbotField(html, "mtype");

  var title = "";
  var tm = /class="title"[^>]*>([^<]+)</.exec(html) || /id="video_title"[^>]*>([^<]+)</.exec(html);
  if (tm) title = tm[1].trim();
  var pic = "";
  var pm = /property="og:image"\s+content="([^"]+)"/.exec(html);
  if (pm) pic = pm[1];
  var metas = [];
  var metaRe = /class="meta"[^>]*>([^<]+)<\/h3>/g;
  var mm;
  while ((mm = metaRe.exec(html)) !== null) metas.push(mm[1].trim());

  var lines = [];
  if (currentId) {
    var token = ikanbotToken(currentId, eToken);
    var api =
      base + "/api/getResN?videoId=" + encodeURIComponent(currentId) +
      "&mtype=" + encodeURIComponent(mtype) +
      "&token=" + encodeURIComponent(token);
    var apiResp = await Widget.http.get(api, { headers: ikanbotHeaders(base) });
    var data = smdlParseData(apiResp);
    if (data && data.state === 1 && data.data && Array.isArray(data.data.list)) {
      for (var k = 1; k < data.data.list.length; k++) {
        var entry = data.data.list[k] || {};
        var resData = entry.resData || "";
        if (!resData) continue;
        var parsed = [];
        try {
          parsed = JSON.parse(resData);
        } catch (e) {
          parsed = [];
        }
        var episodes = [];
        (Array.isArray(parsed) ? parsed : []).forEach(function (row) {
          var urlField = (row && row.url) || "";
          urlField.split("#").forEach(function (part) {
            var seg = part.split("$");
            if (seg.length >= 2 && seg[1]) episodes.push({ name: seg[0], url: seg[1] });
            else if (/^https?:\/\//.test(part)) episodes.push({ name: "播放", url: part });
          });
        });
        if (episodes.length) lines.push({ name: "线路" + (k + 1), episodes: episodes });
      }
    }
  }
  if (!lines.length) throw new Error("爱看未返回播放线路，可能该片暂无资源或域名被墙，可在全局参数换手动域名");
  var line = smdlPickLine(lines, settings.qualityLabel);
  return {
    id: "ikanbot-" + vodId,
    type: "url",
    title: title || "爱看详情",
    coverUrl: pic,
    posterPath: pic,
    releaseDate: metas[1] || "",
    genreTitle: "爱看·" + line.name,
    description: metas.join(" / "),
    mediaType: line.episodes.length > 1 ? "tv" : "movie",
    link: "smdl://ikanbot/" + vodId,
    episodeItems: smdlEpisodeItems(line.episodes, "ikanbot-" + vodId),
  };
}

/* ---------------- 金牌 jinpai（签名 API） ---------------- */

var JINPAI_DOMAINS = [
  "https://www.ksnnhbj.com",
  "https://m.hkybqufgh.com",
  "https://m.sizhengxt.com",
  "https://m.9zhoukj.com",
  "https://m.jiabaide.cn",
];
var JINPAI_KEY = "cb808529bae6b6be45ecfab29a4889bc";
var jinpaiDomainCache = "";

function jinpaiUuid() {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function (c) {
    var r = (Math.random() * 16) | 0;
    var v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

/* 与上游一致：参数按传入顺序拼 k=v（不编码），末尾加 key、t，
   sign = SHA1(MD5(拼串))，请求 URL 里的参数才做 encodeURIComponent */
function jinpaiSignHeaders(params) {
  var t = String(Date.now());
  var parts = [];
  Object.keys(params).forEach(function (k) {
    parts.push(k + "=" + (params[k] == null ? "" : String(params[k])));
  });
  parts.push("key=" + JINPAI_KEY);
  parts.push("t=" + t);
  return {
    "User-Agent": SMDL_UA,
    Accept: "application/json, text/plain, */*",
    t: t,
    sign: smdlSha1(smdlMd5(parts.join("&"))),
    deviceid: jinpaiUuid(),
  };
}

function jinpaiQuery(params) {
  return Object.keys(params)
    .map(function (k) {
      return k + "=" + encodeURIComponent(params[k] == null ? "" : String(params[k]));
    })
    .join("&");
}

async function jinpaiRawGet(domain, path, params) {
  var qs = jinpaiQuery(params);
  var resp = await Widget.http.get(domain + path + (qs ? "?" + qs : ""), {
    headers: jinpaiSignHeaders(params),
  });
  return smdlParseData(resp);
}

async function jinpaiDomain() {
  if (jinpaiDomainCache) return jinpaiDomainCache;
  try {
    if (typeof Widget !== "undefined" && Widget.storage && typeof Widget.storage.get === "function") {
      var saved = Widget.storage.get("smdl-jinpai-domain");
      if (saved) {
        jinpaiDomainCache = smdlStr(saved);
        return jinpaiDomainCache;
      }
    }
  } catch (e) {}
  for (var i = 0; i < JINPAI_DOMAINS.length; i++) {
    try {
      var data = await jinpaiRawGet(JINPAI_DOMAINS[i], "/api/mw-movie/anonymous/get/filer/type", {});
      if (data && data.code !== 122012 && data.data) {
        jinpaiDomainCache = JINPAI_DOMAINS[i];
        try {
          if (typeof Widget !== "undefined" && Widget.storage && typeof Widget.storage.set === "function") {
            Widget.storage.set("smdl-jinpai-domain", jinpaiDomainCache);
          }
        } catch (e2) {}
        return jinpaiDomainCache;
      }
    } catch (e3) {}
  }
  jinpaiDomainCache = JINPAI_DOMAINS[0];
  return jinpaiDomainCache;
}

async function jinpaiGet(path, params) {
  var domain = await jinpaiDomain();
  var data = await jinpaiRawGet(domain, path, params || {});
  if (!data || typeof data !== "object") throw new Error("金牌接口无返回（域名可能失效）");
  if (data.code === 122012) throw new Error("金牌签名被拒（code 122012），上游可能已换 key");
  return data;
}

function jinpaiItem(raw) {
  var id = smdlStr(raw.vodId != null ? raw.vodId : raw.vod_id);
  var pic = smdlStr(raw.vodPic || raw.vod_pic);
  var year = smdlStr(raw.vodYear || raw.vod_year);
  return {
    id: "jinpai-" + id,
    type: "url",
    title: smdlStr(raw.vodName || raw.vod_name),
    coverUrl: pic,
    posterPath: pic,
    releaseDate: year,
    genreTitle: "金牌" + (raw.typeName || raw.type_name ? "·" + (raw.typeName || raw.type_name) : ""),
    description: smdlStr(raw.vodRemarks || raw.vod_remarks || raw.vodContent || raw.vod_content),
    link: "smdl://jinpai/" + id,
  };
}

async function jinpaiList(category, page) {
  if (!category || category === "home") {
    if (page > 1) return [];
    var home = await jinpaiGet("/api/mw-movie/anonymous/v1/home/all/list", {});
    var rawItems = [];
    if (home.data && typeof home.data === "object") {
      Object.keys(home.data).forEach(function (k) {
        var section = home.data[k];
        if (section && Array.isArray(section.list)) rawItems = rawItems.concat(section.list);
      });
    }
    try {
      var hot = await jinpaiGet("/api/mw-movie/anonymous/home/hotSearch", {});
      if (Array.isArray(hot.data)) rawItems = rawItems.concat(hot.data);
    } catch (e) {}
    var seen = {};
    var items = [];
    rawItems.forEach(function (raw) {
      var it = jinpaiItem(raw || {});
      if (it.title && !seen[it.id]) {
        seen[it.id] = 1;
        items.push(it);
      }
    });
    return items;
  }
  var data = await jinpaiGet("/api/mw-movie/anonymous/video/list", {
    area: "",
    filterStatus: "1",
    lang: "",
    pageNum: String(page),
    pageSize: "30",
    sort: "1",
    sortBy: "1",
    type: "",
    type1: category,
    v_class: "",
    year: "",
  });
  var list = data.data && Array.isArray(data.data.list) ? data.data.list : [];
  return list.map(jinpaiItem).filter(function (it) { return it.title; });
}

async function jinpaiSearch(keyword) {
  var data = await jinpaiGet("/api/mw-movie/anonymous/video/searchByWord", {
    keyword: keyword,
    pageNum: "1",
    pageSize: "8",
    sourceCode: "1",
  });
  var list =
    data.data && data.data.result && Array.isArray(data.data.result.list) ? data.data.result.list : [];
  return list.map(jinpaiItem).filter(function (it) { return it.title; });
}

async function jinpaiEpisodeResources(settings, vodId, nid) {
  var domain = await jinpaiDomain();
  var data = await jinpaiGet("/api/mw-movie/anonymous/v2/video/episode/url", {
    clientType: "1",
    id: vodId,
    nid: nid,
  });
  var list = data.data && Array.isArray(data.data.list) ? data.data.list : [];
  var label = smdlStr(settings.qualityLabel).trim().toLowerCase();
  var resources = list
    .filter(function (row) { return row && row.url; })
    .map(function (row) {
      return {
        name: "金牌·" + (smdlStr(row.resolutionName) || "播放"),
        description: smdlStr(row.resolutionName),
        url: smdlStr(row.url),
        customHeaders: {
          "User-Agent": SMDL_UA,
          Origin: domain,
          Referer: domain + "/",
        },
      };
    });
  if (label) {
    resources.sort(function (a, b) {
      var am = a.name.toLowerCase().indexOf(label) >= 0 ? 0 : 1;
      var bm = b.name.toLowerCase().indexOf(label) >= 0 ? 0 : 1;
      return am - bm;
    });
  }
  return resources;
}

async function jinpaiDetail(settings, vodId) {
  var data = await jinpaiGet("/api/mw-movie/anonymous/video/detail", { id: vodId });
  var raw = data.data && typeof data.data === "object" ? data.data : null;
  if (!raw) throw new Error("金牌详情无数据");
  var base = jinpaiItem(raw);
  var episodeList = Array.isArray(raw.episodeList) ? raw.episodeList : [];
  var episodes = episodeList.map(function (ep, idx) {
    return {
      name: smdlStr(ep.name) || "第" + (idx + 1) + "集",
      url: "",
      link: "smdl://jinpai-play/" + vodId + "/" + smdlStr(ep.nid),
      nid: smdlStr(ep.nid),
    };
  });
  var prefetch = Math.max(0, parseInt(settings.prefetchCount, 10) || 0);
  for (var i = 0; i < Math.min(prefetch, episodes.length); i++) {
    try {
      var resources = await jinpaiEpisodeResources(settings, vodId, episodes[i].nid);
      if (resources.length) episodes[i].url = resources[0].url;
    } catch (e) {}
  }
  base.description = smdlStripTags(raw.vodContent || raw.vod_content || base.description);
  base.peoples = smdlPeoples(raw.vodActor || raw.vod_actor, raw.vodDirector || raw.vod_director);
  base.mediaType = episodes.length > 1 ? "tv" : "movie";
  base.episodeItems = smdlEpisodeItems(episodes, "jinpai-" + vodId);
  if (episodes.length === 1 && episodes[0].url) base.videoUrl = episodes[0].url;
  return base;
}

/* ---------------- CMS 采集 ---------------- */

function cmsApiBase(settings, linkApi) {
  var api = smdlStr(linkApi || settings.customCmsApi).trim();
  return api || SMDL_DEFAULT_CMS_API;
}

function cmsUrl(api, params) {
  var sep = api.indexOf("?") >= 0 ? (/[?&]$/.test(api) ? "" : "&") : "?";
  var qs = Object.keys(params)
    .filter(function (k) { return params[k] !== "" && params[k] != null; })
    .map(function (k) { return k + "=" + encodeURIComponent(String(params[k])); })
    .join("&");
  return api + sep + qs;
}

async function cmsGet(settings, params, linkApi) {
  var api = cmsApiBase(settings, linkApi);
  var resp = await Widget.http.get(cmsUrl(api, params), {
    headers: { "User-Agent": SMDL_UA, Accept: "application/json, text/plain, */*" },
  });
  var data = smdlParseData(resp);
  if (!data || typeof data !== "object" || !Array.isArray(data.list)) {
    throw new Error("CMS 接口无返回，请检查全局参数里的自定义 CMS 接口地址");
  }
  return { api: api, data: data };
}

function cmsItem(raw, api, settings) {
  var id = smdlStr(raw.vod_id);
  var pic = smdlStr(raw.vod_pic);
  var isCustom = api && api !== SMDL_DEFAULT_CMS_API;
  var item = {
    id: "cms-" + id,
    type: "url",
    title: smdlStr(raw.vod_name),
    coverUrl: pic,
    posterPath: pic,
    releaseDate: smdlStr(raw.vod_year),
    genreTitle: "CMS" + (raw.type_name ? "·" + raw.type_name : ""),
    description: smdlStr(raw.vod_remarks),
    link: "smdl://cms/" + id + (isCustom ? "?api=" + encodeURIComponent(api) : ""),
  };
  var score = parseFloat(raw.vod_douban_score || raw.vod_score);
  if (score > 0) item.rating = score;
  return item;
}

async function cmsList(settings, category, page) {
  var result = await cmsGet(settings, { ac: "videolist", pg: page, t: category || "" });
  return result.data.list
    .map(function (raw) { return cmsItem(raw, result.api, settings); })
    .filter(function (it) { return it.title; });
}

async function cmsSearch(settings, keyword) {
  var result = await cmsGet(settings, { ac: "list", wd: keyword, pg: 1 });
  return result.data.list
    .map(function (raw) { return cmsItem(raw, result.api, settings); })
    .filter(function (it) { return it.title; });
}

function cmsParseLines(raw) {
  var froms = smdlStr(raw.vod_play_from).split("$$$");
  var urls = smdlStr(raw.vod_play_url).split("$$$");
  var lines = [];
  urls.forEach(function (group, gi) {
    var episodes = [];
    group.split("#").forEach(function (part) {
      if (!part) return;
      var idx = part.indexOf("$");
      if (idx > 0) episodes.push({ name: part.slice(0, idx), url: part.slice(idx + 1) });
      else if (/^https?:\/\//.test(part)) episodes.push({ name: "播放", url: part });
    });
    if (episodes.length) lines.push({ name: froms[gi] || "线路" + (gi + 1), episodes: episodes });
  });
  return lines;
}

async function cmsDetail(settings, vodId, linkApi) {
  var result = await cmsGet(settings, { ac: "detail", ids: vodId }, linkApi);
  var raw = result.data.list[0];
  if (!raw) throw new Error("CMS 详情无数据");
  var base = cmsItem(raw, result.api, settings);
  var lines = cmsParseLines(raw);
  if (!lines.length) throw new Error("CMS 该条目没有播放地址");
  var line = smdlPickLine(lines, settings.qualityLabel);
  base.genreTitle = "CMS·" + (raw.type_name ? raw.type_name + "·" : "") + line.name;
  base.description = smdlStripTags(raw.vod_content || raw.vod_blurb || base.description);
  base.peoples = smdlPeoples(raw.vod_actor, raw.vod_director);
  base.mediaType =
    smdlStr(raw.type_id_1) === "1" ? "movie" : line.episodes.length > 1 ? "tv" : "movie";
  base.episodeItems = smdlEpisodeItems(line.episodes, "cms-" + vodId);
  if (line.episodes.length === 1) base.videoUrl = line.episodes[0].url;
  return base;
}

/* ---------------- 纯 JS SHA256 / HMAC（懂片帝签名用） ---------------- */

function smdlSha256Bytes(inputBytes) {
  var K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  var bytes = inputBytes.slice();
  var origLen = bytes.length;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  var bitHi = Math.floor(origLen / 0x20000000) >>> 0;
  var bitLo = (origLen << 3) >>> 0;
  for (var i = 3; i >= 0; i--) bytes.push((bitHi >>> (8 * i)) & 0xff);
  for (var j = 3; j >= 0; j--) bytes.push((bitLo >>> (8 * j)) & 0xff);
  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
  for (var block = 0; block < bytes.length; block += 64) {
    var W = [];
    for (var w = 0; w < 16; w++) {
      var o = block + w * 4;
      W[w] = ((bytes[o] << 24) | (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3]) >>> 0;
    }
    for (var t = 16; t < 64; t++) {
      var s0 = (rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3)) >>> 0;
      var s1 = (rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10)) >>> 0;
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
    }
    var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (var s = 0; s < 64; s++) {
      var S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      var ch = ((e & f) ^ (~e & g)) >>> 0;
      var temp1 = (h + S1 + ch + K[s] + W[s]) >>> 0;
      var S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      var maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      var temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  var out = [];
  H.forEach(function (x) {
    for (var i = 3; i >= 0; i--) out.push((x >>> (8 * i)) & 0xff);
  });
  return out;
}

function smdlBytesToHex(bytes) {
  return bytes.map(function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
}

function smdlSha256(input) {
  return smdlBytesToHex(smdlSha256Bytes(smdlUtf8Bytes(input)));
}

function smdlHmacSha256Hex(key, message) {
  var keyBytes = smdlUtf8Bytes(key);
  if (keyBytes.length > 64) keyBytes = smdlSha256Bytes(keyBytes);
  while (keyBytes.length < 64) keyBytes.push(0);
  var ipad = keyBytes.map(function (b) { return b ^ 0x36; });
  var opad = keyBytes.map(function (b) { return b ^ 0x5c; });
  var inner = smdlSha256Bytes(ipad.concat(smdlUtf8Bytes(message)));
  return smdlBytesToHex(smdlSha256Bytes(opad.concat(inner)));
}

/* ---------------- 热播 rebo（签名表单 API，未真机验证） ---------------- */

var REBO_BASE = "http://v.rbotv.cn";
var REBO_BOUNDARY = "18a7affc-a82a-4dc2-a848-7b0658d7665c";
var REBO_SECRET = "7gp0bnd2sr85ydii2j32pcypscoc4w6c7g5spl";

async function reboPost(path, params) {
  var fields = {};
  Object.keys(params || {}).forEach(function (k) { fields[k] = params[k]; });
  var ts = String(Math.floor(Date.now() / 1000));
  fields.sign = smdlMd5(REBO_SECRET + ts);
  fields.timestamp = ts;
  var body = "";
  Object.keys(fields).forEach(function (k) {
    body += "--" + REBO_BOUNDARY + "\r\n";
    body += 'Content-Disposition: form-data; name="' + k + '"\r\n\r\n';
    body += smdlStr(fields[k]) + "\r\n";
  });
  body += "--" + REBO_BOUNDARY + "--\r\n";
  var resp = await Widget.http.post(REBO_BASE + path, body, {
    headers: {
      "User-Agent": "okhttp-okgo/jeasonlzy",
      "Accept-Language": "zh-CN,zh;q=0.8",
      Referer: REBO_BASE,
      "Content-Type": "multipart/form-data; boundary=" + REBO_BOUNDARY,
    },
  });
  var data = smdlParseData(resp);
  if (!data || typeof data !== "object") throw new Error("热播接口无返回（域名或签名可能已失效）");
  return data;
}

function reboItem(raw) {
  var id = smdlStr(raw.vod_id);
  var pic = smdlStr(raw.vod_pic || raw.vod_pic_thumb);
  return {
    id: "rebo-" + id,
    type: "url",
    title: smdlStr(raw.vod_name),
    coverUrl: pic,
    posterPath: pic,
    genreTitle: "热播",
    description: smdlStr(raw.vod_remarks),
    link: "smdl://rebo/" + id,
  };
}

async function reboList(page) {
  var data;
  if (page > 1) {
    data = await reboPost("/v3/home/type_search", { type_id: "1", limit: "12", page: String(page) });
  } else {
    data = await reboPost("/v3/type/tj_vod", { "": "" });
  }
  var list = (data.data && (data.data.list || data.data.cai)) || [];
  return list
    .filter(function (raw) { return smdlStr(raw.vod_id) !== "0"; })
    .map(reboItem)
    .filter(function (it) { return it.title; });
}

async function reboSearch(keyword) {
  var data = await reboPost("/v3/home/search", { limit: "12", page: "1", keyword: keyword });
  var list = (data.data && data.data.list) || [];
  return list
    .filter(function (raw) { return smdlStr(raw.vod_id) !== "0"; })
    .map(reboItem)
    .filter(function (it) { return it.title; });
}

async function reboDetail(settings, vodId) {
  var data = await reboPost("/v3/home/vod_details", { vod_id: vodId });
  var raw = data.data;
  if (!raw) throw new Error("热播详情无数据");
  var lines = [];
  (raw.vod_play_list || []).forEach(function (group, gi) {
    var episodes = [];
    (group.urls || []).forEach(function (ep, idx) {
      if (!ep.url) return;
      var payload = { url: ep.url, p: group.parse_urls || [], r: group.referer || "", u: group.ua || "" };
      episodes.push({
        name: ep.name || "第" + (idx + 1) + "集",
        url: "",
        link: "smdl://rebo-play/" + encodeURIComponent(JSON.stringify(payload)),
      });
    });
    if (episodes.length) {
      lines.push({ name: "线路" + (gi + 1) + (group.flag ? "(" + group.flag + ")" : ""), episodes: episodes });
    }
  });
  if (!lines.length) throw new Error("热播该条目没有播放线路");
  var line = smdlPickLine(lines, settings.qualityLabel);
  var pic = smdlStr(raw.vod_pic);
  return {
    id: "rebo-" + vodId,
    type: "url",
    title: smdlStr(raw.vod_name) || "热播详情",
    coverUrl: pic,
    posterPath: pic,
    releaseDate: smdlStr(raw.vod_year),
    genreTitle: "热播·" + line.name,
    description: smdlStripTags(raw.vod_content || raw.vod_remarks),
    peoples: smdlPeoples(raw.vod_actor, raw.vod_director),
    mediaType: line.episodes.length > 1 ? "tv" : "movie",
    link: "smdl://rebo/" + vodId,
    episodeItems: smdlEpisodeItems(line.episodes, "rebo-" + vodId),
  };
}

async function reboResolve(payloadJson) {
  var payload = JSON.parse(payloadJson);
  var headers = {};
  if (payload.r) headers.Referer = payload.r;
  if (payload.u) headers["User-Agent"] = payload.u;
  var parseUrls = Array.isArray(payload.p) ? payload.p : [];
  if (parseUrls.length) {
    try {
      var resp = await Widget.http.get(parseUrls[0] + encodeURIComponent(payload.url), {
        headers: { "User-Agent": "okhttp-okgo/jeasonlzy", Referer: REBO_BASE },
      });
      var data = smdlParseData(resp);
      var url = (data && (data.url || (data.data && data.data.url))) || "";
      if (url) return [{ name: "热播", url: url, customHeaders: headers }];
    } catch (e) {}
    throw new Error("热播线路解析失败");
  }
  if (!payload.url) throw new Error("热播播放地址为空");
  return [{ name: "热播", url: payload.url, customHeaders: headers }];
}

/* ---------------- 懂片帝 dongpiandi（HMAC 签名 API，未真机验证） ---------------- */

var DONGPIANDI_BASE = "https://dongpiandi.ai";
var DONGPIANDI_KEY = "8b9a908a05eac640e1ee06f52acaa741bfe4ba9e004eeffdbeb635e532e06666";
var DONGPIANDI_UA =
  "Mozilla/5.0 (Linux; Android 11; Pixel 5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Mobile Safari/537.36";

function dongpiandiHeaders(method, pathWithQuery) {
  var ts = String(Date.now());
  var nonce = "";
  for (var i = 0; i < 16; i++) nonce += "0123456789abcdef".charAt(Math.floor(Math.random() * 16));
  var signText = method + "\n" + pathWithQuery + "\n" + ts + "\n" + nonce;
  return {
    "x-ai-movie-timestamp": ts,
    "x-ai-movie-nonce": nonce,
    "x-ai-movie-signature": smdlHmacSha256Hex(DONGPIANDI_KEY, signText),
    "User-Agent": DONGPIANDI_UA,
    Accept: "application/json",
  };
}

function dongpiandiPath(path, params) {
  var keys = Object.keys(params || {}).sort();
  if (!keys.length) return path;
  var qs = keys
    .map(function (k) { return k + "=" + encodeURIComponent(smdlStr(params[k])); })
    .join("&");
  return path + "?" + qs;
}

async function dongpiandiGet(path, params) {
  var full = dongpiandiPath(path, params);
  var resp = await Widget.http.get(DONGPIANDI_BASE + full, {
    headers: dongpiandiHeaders("GET", full),
  });
  var data = smdlParseData(resp);
  if (!data || typeof data !== "object") throw new Error("懂片帝接口无返回（签名或域名可能已失效）");
  return data;
}

async function dongpiandiPost(path, params, bodyObj) {
  var full = dongpiandiPath(path, params);
  var headers = dongpiandiHeaders("POST", full);
  headers["Content-Type"] = "application/json";
  var resp = await Widget.http.post(DONGPIANDI_BASE + full, JSON.stringify(bodyObj || {}), {
    headers: headers,
  });
  var data = smdlParseData(resp);
  if (!data || typeof data !== "object") throw new Error("懂片帝接口无返回（签名或域名可能已失效）");
  return data;
}

function dongpiandiItem(raw) {
  var id = smdlStr(raw.id);
  var pic = smdlStr(raw.poster_url);
  var item = {
    id: "dongpiandi-" + id,
    type: "url",
    title: smdlStr(raw.title || raw.normalized_title),
    coverUrl: pic,
    posterPath: pic,
    releaseDate: raw.year ? String(raw.year) : "",
    genreTitle: "懂片帝",
    description: smdlStr(raw.remarks),
    link: "smdl://dongpiandi/" + id,
  };
  return item;
}

async function dongpiandiList(category, page) {
  var params = { page: page, limit: 20, intent: "latest_catalog" };
  if (category) params.kind = category;
  var data = await dongpiandiGet("/v1/browse/catalog", params);
  var cards = Array.isArray(data.cards) ? data.cards : [];
  return cards.map(dongpiandiItem).filter(function (it) { return it.title; });
}

async function dongpiandiSearch(keyword) {
  var data = await dongpiandiGet("/v1/browse/catalog", {
    page: 1, limit: 20, intent: "catalog_search", q: keyword,
  });
  var cards = Array.isArray(data.cards) ? data.cards : [];
  return cards.map(dongpiandiItem).filter(function (it) { return it.title; });
}

function dongpiandiLineOptions(data) {
  var options = (data && data.line_options) || [];
  var tickets = options.filter(function (o) { return o && o.url_kind === "resolve_ticket"; });
  tickets.sort(function (a, b) {
    var a4 = /4k/i.test(smdlStr(a.label)) ? 0 : 1;
    var b4 = /4k/i.test(smdlStr(b.label)) ? 0 : 1;
    return a4 - b4;
  });
  var labels = {};
  tickets.forEach(function (o) { labels[smdlStr(o.label).trim()] = 1; });
  var direct = options.filter(function (o) {
    return o && o.url_kind === "m3u8" && /^https?:\/\//.test(smdlStr(o.url)) && !labels[smdlStr(o.label).trim()];
  });
  return tickets.concat(direct);
}

async function dongpiandiDetail(settings, vodId) {
  var raw = await dongpiandiGet("/v1/catalog/" + encodeURIComponent(vodId), {});
  var episodesRaw = Array.isArray(raw.episodes) ? raw.episodes : [];
  if (!episodesRaw.length) throw new Error("懂片帝详情没有分集");
  var lineCount = 0;
  var firstToken = episodesRaw[0] && episodesRaw[0].token;
  if (firstToken) {
    try {
      var resolved = await dongpiandiGet(
        "/v1/playback/resolve/" + encodeURIComponent(firstToken), { view: "compact" }
      );
      lineCount = dongpiandiLineOptions(resolved).length;
    } catch (e) {}
  }
  var episodes = episodesRaw.map(function (ep, idx) {
    var token = smdlStr(ep.token);
    return {
      name: ep.title || "第" + (ep.number != null ? ep.number : idx + 1) + "集",
      url: "",
      link: "smdl://dongpiandi-play/0/" + encodeURIComponent(token),
    };
  });
  var pic = smdlStr(raw.poster_url);
  return {
    id: "dongpiandi-" + vodId,
    type: "url",
    title: smdlStr(raw.title || raw.normalized_title) || "懂片帝详情",
    coverUrl: pic,
    posterPath: pic,
    releaseDate: raw.year ? String(raw.year) : "",
    genreTitle: "懂片帝" + (lineCount ? "·" + lineCount + "条线路" : ""),
    description: smdlStripTags(raw.description || raw.remarks),
    peoples: smdlPeoples(
      Array.isArray(raw.actors) ? raw.actors.join(",") : "",
      Array.isArray(raw.directors) ? raw.directors.join(",") : ""
    ),
    mediaType: episodes.length > 1 ? "tv" : "movie",
    link: "smdl://dongpiandi/" + vodId,
    episodeItems: smdlEpisodeItems(episodes, "dongpiandi-" + vodId),
  };
}

async function dongpiandiResolve(lineIndex, token) {
  var data = await dongpiandiGet(
    "/v1/playback/resolve/" + encodeURIComponent(token), { view: "compact" }
  );
  var options = dongpiandiLineOptions(data);
  var headers = { Referer: DONGPIANDI_BASE + "/", "User-Agent": DONGPIANDI_UA };
  var resources = [];
  for (var i = 0; i < options.length; i++) {
    var opt = options[i];
    var url = smdlStr(opt.url);
    if (opt.url_kind === "resolve_ticket" && /^resolve:\/\//.test(url)) {
      try {
        var ticket = url.replace(/^resolve:\/\//, "");
        var lineData = await dongpiandiPost("/v1/playback/resolve-line", { view: "compact" }, { ticket: ticket });
        var lineUrl = lineData && lineData.line && lineData.line.url;
        if (lineUrl && /^https?:\/\//.test(lineUrl)) {
          resources.push({ name: "懂片帝·" + (opt.label || "线路"), url: lineUrl, customHeaders: headers });
        }
      } catch (e) {}
    } else if (/^https?:\/\//.test(url)) {
      resources.push({ name: "懂片帝·" + (opt.label || "线路"), url: url, customHeaders: headers });
    }
  }
  if (!resources.length) throw new Error("懂片帝未返回可用播放线路");
  var idx = parseInt(lineIndex, 10) || 0;
  if (idx > 0 && idx < resources.length) {
    var picked = resources.splice(idx, 1)[0];
    resources.unshift(picked);
  }
  return resources;
}

/* ---------------- 豆瓣推荐 douban（榜单，无播放地址） ---------------- */

var DOUBAN_HEADERS = {
  "User-Agent": SMDL_UA,
  Referer: "https://movie.douban.com/",
  Accept: "application/json, text/plain, */*",
};

function doubanItem(raw) {
  var id = smdlStr(raw.id);
  var pic = smdlStr(raw.cover || raw.img);
  var item = {
    id: "douban-" + id,
    type: "url",
    title: smdlStr(raw.title),
    coverUrl: pic,
    posterPath: pic,
    releaseDate: smdlStr(raw.year),
    genreTitle: "豆瓣推荐",
    description: smdlStr(raw.episodes_info || raw.sub_title),
    link: "smdl://douban/" + id + "?title=" + encodeURIComponent(smdlStr(raw.title)),
  };
  var rate = parseFloat(raw.rate);
  if (rate > 0) item.rating = rate;
  return item;
}

async function doubanList(category, page) {
  var type = category === "tv" ? "tv" : "movie";
  var start = (page - 1) * 20;
  var url =
    "https://movie.douban.com/j/search_subjects?type=" + type +
    "&tag=" + encodeURIComponent("热门") +
    "&page_limit=20&page_start=" + start;
  var resp = await Widget.http.get(url, { headers: DOUBAN_HEADERS });
  var data = smdlParseData(resp);
  var subjects = data && Array.isArray(data.subjects) ? data.subjects : [];
  return subjects.map(doubanItem).filter(function (it) { return it.title; });
}

async function doubanSearch(keyword) {
  var url = "https://movie.douban.com/j/subject_suggest?q=" + encodeURIComponent(keyword);
  var resp = await Widget.http.get(url, { headers: DOUBAN_HEADERS });
  var data = smdlParseData(resp);
  var list = Array.isArray(data) ? data : [];
  return list.map(doubanItem).filter(function (it) { return it.title; });
}

function doubanDetail(vodId, title) {
  return {
    id: "douban-" + vodId,
    type: "url",
    title: title || "豆瓣条目",
    genreTitle: "豆瓣推荐",
    description:
      "豆瓣推荐只有榜单信息，没有播放地址。用片名在爱看/金牌/热播/懂片帝/CMS 里搜索播放。豆瓣页：https://movie.douban.com/subject/" +
      vodId + "/",
    link: "smdl://douban/" + vodId,
    episodeItems: [],
  };
}

/* ---------------- 网盘站 木偶 muou / 玩偶 wogg + 网盘驱动 ----------------
 * 站点抓取与驱动逻辑拆自 SMDL index.js 的 muou/wogg 站点及内置
 * 夸克/百度/115 驱动后重写。播放链路需要用户自己的网盘 Cookie
 * （全局参数里填），无真实 Cookie 未真机验证：站点域名、详情页
 * 链接提取、转存/直链接口是最可能要按报错修的环节。
 * Cookie 会随全局参数存进 Widget.storage（明文），仅供个人使用。 */

var MUOU_BASES = [
  "https://333.333291.xyz",
  "https://123.666291.xyz",
  "https://www.muoua.top",
  "https://666.666291.xyz",
  "http://www.muoua.top",
  "http://333.333291.xyz",
  "https://mo.666291.xyz",
  "https://mo.muouso.fun",
];
var WOGG_BASES = [
  "https://woggpan.888484.xyz",
  "https://www.wogg.net",
  "https://www.wogg.com",
  "https://www.wogg.link",
  "https://wogg.xxooo.cf",
  "https://wogg.333232.xyz",
  "https://woggpan.333232.xyz",
  "https://wogg.heshiheng.top",
  "https://www.wogg.one",
  "https://www.wogg.lol",
];
var PAN_SITE_HEADERS = {
  "User-Agent": SMDL_UA,
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
};
var panBaseCache = {};

/* 无定时器超时竞速：favicon 轮询等 promise，轮数耗完返回
   {timeout:true}，防单个域名挂起拖死整站竞速 */
async function smdlRaceWait(promise, rounds) {
  var state = { done: false, value: null, error: null };
  promise.then(function (v) { state.done = true; state.value = v; },
    function (e) { state.done = true; state.error = e; });
  for (var r = 0; r < (rounds || 30) && !state.done; r++) {
    try { await Widget.http.get("https://www.baidu.com/favicon.ico?rw=" + r, { headers: {} }); } catch (e) {}
  }
  if (!state.done) return { timeout: true };
  if (state.error) throw state.error;
  return state.value;
}
async function panSiteFetch(siteKey, bases, path) {
  var paths = Array.isArray(path) ? path : [path];
  var order = bases.slice();
  if (panBaseCache[siteKey]) {
    order = [panBaseCache[siteKey]].concat(
      bases.filter(function (b) { return b !== panBaseCache[siteKey]; })
    );
  }
  var lastErr = null;
  var cfBlocked = false;
  /* v1.3.62 逐域名诊断 + 提速：旧版只留最后一个错误、诊断又截
     30 字，截图看不出哪个域名 403/超时；且每条路径都串行跑
     一遍 corsproxy 兜底（3 路径 x 直连25轮+代理25轮），慢的
     大头在这。新版记录每个域名结果码拼进错误首行；CF 已拦
     时不再换路径重试（同域名换路径照样拦）；代理兜底只在
     全部路径直连失败后跑一次。 */
  var baseStat = {};
  function hostOf(base) { return base.replace(/^https?:\/\//, ""); }
  function statLine() {
    return order.map(function (b) {
      return hostOf(b) + ":" + (baseStat[b] || "未回");
    }).join(" ");
  }
  function codeOf(e) {
    var m = smdlStr(e && e.message);
    if (/403/.test(m)) return "403";
    if (/Cloudflare|防护/.test(m)) return "CF拦";
    if (/页面无内容|代理页无内容/.test(m)) return "无内容";
    var code = /\b(4\d\d|5\d\d)\b/.exec(m);
    if (code) return code[1];
    return m ? m.slice(0, 12) : "错";
  }
  for (var j = 0; j < paths.length; j++) {
    var attempt = function (base) {
      return Widget.http.get(base + paths[j], {
        headers: Object.assign({}, PAN_SITE_HEADERS, { Referer: base + "/" }),
      }).then(function (resp) {
        var html = smdlStr(smdlParseData(resp));
        if (/just a moment|attention required/i.test(html) && html.length < 20000) {
          cfBlocked = true;
          baseStat[base] = "CF拦";
          throw new Error("被站点防护拦截（Cloudflare）");
        }
        if (html && /module-(item|search-item|row-info)|page-title|voddetail\/|vod\/detail\/id\//.test(html)) {
          baseStat[base] = "OK";
          return { base: base, html: html };
        }
        baseStat[base] = "无内容" + (html ? html.length : 0);
        throw new Error("页面无内容");
      }, function (e) {
        baseStat[base] = codeOf(e);
        throw e;
      });
    };
    var racedRaw = new Promise(function (resolve) {
      var pending = order.length;
      var settled = false;
      order.forEach(function (base) {
        attempt(base).then(function (r) {
          if (!settled) { settled = true; resolve(r); }
        }, function (e) {
          lastErr = e;
          if (/403/.test(smdlStr(e && e.message))) cfBlocked = true;
          if (--pending === 0 && !settled) { settled = true; resolve(null); }
        });
      });
    });
    var raced = await smdlRaceWait(racedRaw, 25).catch(function () { return null; });
    if (raced && raced.timeout) {
      order.forEach(function (b) { if (!baseStat[b]) baseStat[b] = "超时"; });
      raced = null;
    }
    if (raced) {
      panBaseCache[siteKey] = raced.base;
      return raced;
    }
    if (cfBlocked) break;
  }
  /* 代理兜底只跑一次（首条路径、前两个域名） */
  var proxyBases = order.slice(0, 2);
  var proxyRaw = new Promise(function (resolve) {
    var pending = proxyBases.length;
    var settled = false;
    proxyBases.forEach(function (base) {
      Widget.http.get(
        "https://corsproxy.link/?url=" + encodeURIComponent(base + paths[0]),
        { headers: PAN_SITE_HEADERS }
      ).then(function (presp) {
        var phtml = smdlStr(smdlParseData(presp));
        if (phtml && /module-(item|search-item|row-info)|page-title|voddetail\/|vod\/detail\/id\//.test(phtml)) {
          if (!settled) { settled = true; resolve({ base: base, html: phtml }); }
          return;
        }
        throw new Error("代理页无内容");
      }).catch(function (e) {
        lastErr = e;
        baseStat[base] = (baseStat[base] || "") + "/代理" + codeOf(e);
        if (--pending === 0 && !settled) { settled = true; resolve(null); }
      });
    });
  });
  var proxyRaced = await smdlRaceWait(proxyRaw, 25).catch(function () { return null; });
  if (proxyRaced && proxyRaced.timeout) proxyRaced = null;
  if (proxyRaced) {
    panBaseCache[siteKey] = proxyRaced.base;
    return proxyRaced;
  }
  throw new Error(
    "[" + statLine() + "] " +
      (cfBlocked ? "被防护拦" : "域名都打不开") +
      "：" + (lastErr ? lastErr.message : "")
  );
}

function panSiteAbsUrl(base, url) {
  var u = smdlStr(url).trim();
  if (!u) return "";
  if (u.indexOf("/img.php?url=") === 0) return decodeURIComponent(u.slice(13));
  if (/^https?:\/\//i.test(u)) return u;
  if (u.indexOf("//") === 0) return "https:" + u;
  return base + (u.charAt(0) === "/" ? u : "/" + u);
}

function panSiteParseItems(siteKey, base, html) {
  var siteName = siteKey === "muou" ? "木偶" : "玩偶";
  var items = [];
  var seen = {};
  var chunks = html.split(/module-(?:search-)?item(?=["\s>])/);
  for (var i = 1; i < chunks.length; i++) {
    var chunk = chunks[i].slice(0, 4000);
    var hrefM =
      /href="([^"]*(?:voddetail\/|vod\/detail\/id\/)[^"]*)"/.exec(chunk) ||
      /href="(\/[^"]*\.html)"/.exec(chunk);
    if (!hrefM) continue;
    var href = hrefM[1];
    var idM = /voddetail\/([^".]+)\.html/.exec(href) || /vod\/detail\/id\/(\d+)/.exec(href);
    var vodId = idM ? idM[1] : href;
    if (seen[vodId]) continue;
    var titleM =
      /class="video-serial"[^>]*title="([^"]+)"/.exec(chunk) ||
      /<h3[^>]*>\s*<a[^>]*title="([^"]+)"/.exec(chunk) ||
      /<img[^>]*alt="([^"]+)"/.exec(chunk) ||
      /title="([^"]+)"/.exec(chunk);
    var title = titleM ? smdlStripTags(titleM[1]) : "";
    if (!title) continue;
    var picM = /<img[^>]*(?:data-src|src)="([^"]+)"/.exec(chunk);
    var remarkM =
      /class="module-item-text"[^>]*>([^<]*)</.exec(chunk) ||
      /class="video-serial"[^>]*>([^<]*)</.exec(chunk);
    seen[vodId] = 1;
    var pic = panSiteAbsUrl(base, picM ? picM[1] : "");
    items.push({
      id: siteKey + "-" + vodId,
      type: "url",
      title: title,
      coverUrl: pic,
      posterPath: pic,
      genreTitle: siteName + " [网盘]",
      description: remarkM ? smdlStripTags(remarkM[1]) : "",
      link: "smdl://" + siteKey + "/" + encodeURIComponent(vodId),
    });
  }
  if (!items.length) {
    var linkRe = /href="([^"]*(?:voddetail\/|vod\/detail\/id\/)[^"]*)"[^>]*>([\s\S]{0,300}?)<\/a>/g;
    var lm;
    while ((lm = linkRe.exec(html))) {
      var idM2 = /voddetail\/([^".]+)\.html/.exec(lm[1]) || /vod\/detail\/id\/(\d+)/.exec(lm[1]);
      var vid = idM2 ? idM2[1] : lm[1];
      if (seen[vid]) continue;
      var t = smdlStripTags(lm[2]);
      if (!t || t.length < 2) continue;
      seen[vid] = 1;
      items.push({
        id: siteKey + "-" + vid, type: "url", title: t.slice(0, 80),
        coverUrl: "", posterPath: "", genreTitle: siteName + " [网盘]",
        description: "", link: "smdl://" + siteKey + "/" + encodeURIComponent(vid),
      });
    }
  }
  return items;
}

async function muouList(category, page) {
  var id = category || "1";
  var r = await panSiteFetch(
    "muou", MUOU_BASES,
    "/index.php/vod/show/id/" + id + "/page/" + page + ".html"
  );
  return panSiteParseItems("muou", r.base, r.html);
}

async function muouSearch(keyword) {
  var kw = encodeURIComponent(keyword);
  var r = await panSiteFetch("muou", MUOU_BASES, [
    "/index.php/vod/search.html?wd=" + kw,
    "/index.php/vod/search/wd/" + kw + ".html",
    "/vodsearch/-------------.html?wd=" + kw,
  ]);
  return panSiteParseItems("muou", r.base, r.html);
}

async function woggList(category, page) {
  var id = category || "1";
  var parts = [id, "", "", "", "", "", "", "", page, "", "", ""];
  var r = await panSiteFetch(
    "wogg", WOGG_BASES,
    "/index.php/vodshow/" + parts.join("-") + ".html"
  );
  return panSiteParseItems("wogg", r.base, r.html);
}

async function woggSearch(keyword) {
  var kw = encodeURIComponent(keyword);
  var r = await panSiteFetch("wogg", WOGG_BASES, [
    "/vodsearch/-------------.html?wd=" + kw,
    "/index.php/vodsearch/-------------.html?wd=" + kw,
    "/index.php/vod/search.html?wd=" + kw,
  ]);
  return panSiteParseItems("wogg", r.base, r.html);
}

/* 从详情页 HTML 提取网盘分享链接（含提取码） */
/* 分享去重键：只剥提取码参数，保留 surl 等标识参数。
   旧键用问号前部分，share/init?surl=A 与 ?surl=B 会被误判同一条，
   一条 TG 消息里 ## 分隔的多条百度分享只剩一条候选（v1.3.20 根因） */
function panShareKey(pan, url) {
  var u = smdlStr(url).replace(/([?&])(pwd|password)=[^&]*/gi, "$1").replace(/[?&]+$/, "");
  return pan + "|" + u;
}

function panParseLinks(html) {
  var text = smdlStr(html).replace(/&amp;/g, "&");
  var patterns = [
    { pan: "quark", name: "夸克", re: /https:\/\/pan\.quark\.cn\/s\/[A-Za-z0-9_-]+(?:\?[^"'<>\s]*)?/g },
    { pan: "baidu", name: "百度", re: /https:\/\/pan\.baidu\.com\/(?:s\/[A-Za-z0-9_-]+|share\/init\?surl=[A-Za-z0-9_-]+)(?:[?&][^"'<>\s]*)?/g },
    { pan: "115", name: "115", re: /https:\/\/(?:115|anxia|115cdn)\.com\/s\/[A-Za-z0-9]+(?:\?[^"'<>\s]*)?/g },
    { pan: "uc", name: "UC", re: /https:\/\/drive\.uc\.cn\/s\/[A-Za-z0-9_-]+(?:\?[^"'<>\s]*)?/g },
    { pan: "ali", name: "阿里云盘", re: /https:\/\/(?:www\.)?(?:aliyundrive|alipan)\.com\/s\/[A-Za-z0-9_-]+(?:\?[^"'<>\s]*)?/g },
        { pan: "123", name: "123网盘", re: /https:\/\/(?:www\.)?(?:123pan\.cn|123(?:pan|684|865|912)\.[a-z]+)\/s\/[A-Za-z0-9_-]+(?:\?[^"'<>\s]*)?/g },
    { pan: "xunlei", name: "迅雷", re: /https:\/\/pan\.xunlei\.com\/s\/[A-Za-z0-9_-]+(?:\?[^"'<>\s]*)?/g },
  ];
  var out = [];
  var seen = {};
  patterns.forEach(function (p) {
    var m;
    p.re.lastIndex = 0;
    while ((m = p.re.exec(text))) {
      var url = m[0].replace(/[，。；、）)]+$/, "");
      var key = panShareKey(p.pan, url);
      if (seen[key]) continue;
      seen[key] = 1;
      var pwd = "";
      var pwdM = /[?&](?:pwd|password)=([A-Za-z0-9]{4,8})/.exec(url);
      if (pwdM) pwd = pwdM[1];
      if (!pwd) {
        var tail = text.slice(m.index + m[0].length, m.index + m[0].length + 120);
        var tailM = /(?:提取码|访问码|密码|pwd)[：:\s]*([A-Za-z0-9]{4,8})/i.exec(tail);
        if (tailM) pwd = tailM[1];
      }
      out.push({ pan: p.pan, name: p.name, url: url, pwd: pwd });
    }
  });
  return out;
}

function panCookieFor(settings, pan) {
  if (pan === "quark") return smdlStr(settings.quarkCookie).trim();
  if (pan === "baidu") return smdlStr(settings.baiduCookie).trim();
  if (pan === "115") return smdlStr(settings.pan115Cookie).trim();
  return "";
}

/* 转存模式：directFirst 不转存优先（默认，直取失败转存兜底）/
   allowTransfer 允许转存兜底（夸克转存优先旧方式）/
   neverTransfer 从不转存（只直取，不行明确提示） */
function panTransferMode(settings) {
  var m = smdlStr(settings && settings.transferMode).trim();
  if (m === "allowTransfer" || m === "neverTransfer") return m;
  return "directFirst";
}

function panPlayLink(payload) {
  return "smdl://pan-play/" + encodeURIComponent(JSON.stringify(payload));
}

/* 网盘直链播放请求头（loadResource 返回的 customHeaders，官方规范字段）。
   百度 pcs 大文件直链认专用 UA + BDUSS：OpenList 等公开实现用
   User-Agent: pan.baidu.com（或 netdisk），浏览器/App 串会被拦或限速；
   Cookie 只留 BDUSS/STOKEN，避免整段 Cookie 把播放器请求弄坏。
   夸克认 PC 客户端 UA + Referer: pan.quark.cn，115 认桌面 UA +
   Referer: 115.com。三家直链都是签名链，加官方的跳过起播前重定向
   探测头（X-Forward-Skip-Redirect-Probe，客户端过滤不发给 CDN），
   避免探测请求不带头被拦后整条线被判死。 */
function baiduPlayCookie(cookie) {
  var parts = [];
  ["BDUSS", "STOKEN"].forEach(function (k) {
    var m = new RegExp("(?:^|;\\s*)" + k + "=([^;]+)").exec(smdlStr(cookie));
    if (m) parts.push(k + "=" + m[1].trim());
  });
  return parts.length ? parts.join("; ") : smdlStr(cookie).trim();
}
function panPlayHeaders(pan, cookie, baiduUa) {
  if (pan === "baidu") {
    return {
      "User-Agent": baiduUa || "pan.baidu.com",
      Referer: "https://pan.baidu.com/",
      Cookie: baiduPlayCookie(cookie),
      "X-Forward-Skip-Redirect-Probe": "1",
    };
  }
  if (pan === "quark") {
    return {
      "User-Agent": QUARK_UA,
      Referer: "https://pan.quark.cn/",
      Origin: "https://pan.quark.cn",
      Cookie: cookie,
      "X-Forward-Skip-Redirect-Probe": "1",
    };
  }
  return {
    "User-Agent": PAN115_UA,
    Referer: "https://115.com/",
    Cookie: cookie,
    "X-Forward-Skip-Redirect-Probe": "1",
  };
}
/* 夸克原画对比线（v1.3.23）：同一 dlink 两条，URL 加 fragment
   防 Rex 按 URL 去重合并。第一条现有头（含 skip-probe），第二条
   去掉 X-Forward-Skip-Redirect-Probe，其余头（Referer/客户端
   UA/整段 cookie/Origin）完全相同，隔离探测跳过头的影响。 */
/* 原画线 URL 加文件名 fragment（v1.3.28）：dlink 无扩展名 +
   octet-stream，Rex 起播探测认不出视频类型判死线。fragment 不发
   服务器，只给探测看扩展名。文件名取 basename 编码，扩展名保留
   可读；无扩展名补 .mp4。tag 前置（#smdl-no-probe-文件名.mkv）
   保扩展名在末尾且对比线 URL 不同防去重。 */
function panFileFragmentUrl(url, fileName, tag) {
  var base = smdlStr(url).split("#")[0];
  var name = smdlStr(fileName).split("/").pop().trim() || "video.mp4";
  if (!/\.[A-Za-z0-9]{2,5}$/.test(name)) name += ".mp4";
  var frag = (tag ? tag + "-" : "") + encodeURIComponent(name);
  return base + "#" + frag;
}
function panOriginalResources(name, url, headers, fileName) {
  var noProbe = {};
  Object.keys(headers || {}).forEach(function (k) {
    if (k !== "X-Forward-Skip-Redirect-Probe") noProbe[k] = headers[k];
  });
  var mainUrl = panFileFragmentUrl(url, fileName, "");
  var fragUrl = panFileFragmentUrl(url, fileName, "smdl-no-probe");
  return [
    { name: name, url: mainUrl, videoURL: mainUrl, customHeaders: headers, playerType: "app" },
    { name: name + "·无探测跳过", url: fragUrl, videoURL: fragUrl, customHeaders: noProbe, playerType: "app" },
  ];
}

/* v1.3.37 直链 query 参数规范编码（夸克 auth_key 等同百度 sign 病）：
   每参数先解码再 encodeURIComponent，防宿主二次处理弄坏签名 */
function panNormalizeUrl(url) {
  var u = smdlStr(url);
  var qi = u.indexOf("?");
  if (qi < 0) return u;
  var base = u.slice(0, qi), query = u.slice(qi + 1).split("#")[0];
  var parts = query.split("&").map(function (kv) {
    var eq = kv.indexOf("=");
    if (eq < 0) return kv;
    var k = kv.slice(0, eq), v = kv.slice(eq + 1), d = v;
    try { d = decodeURIComponent(v); } catch (e) {}
    return k + "=" + encodeURIComponent(d);
  });
  return base + "?" + parts.join("&");
}
function quarkOriginalResources(url, headers, fileName) {
  /* v1.3.51 仅UA 线 URL 加 smdl-ua fragment 与原画线区分：
     v1.3.50 两线同 URL，Rex 按 URL 去重（v1.3.14 实证）会把
     仅UA 线合并掉，对比测试少一条。
     v1.3.49 探活实锤：夸克 CDN 裸链 206、带 Referer/UA/Cookie
     全头 412。原画只给裸链，不带 customHeaders。 */
  var base = panNormalizeUrl(url);
  var u = panFileFragmentUrl(base, fileName, "");
  return [
    { name: "夸克原画", url: u, videoURL: u },
    { name: "夸克原画·无片段", url: base, videoURL: base },
    { name: "夸克原画·UA+Ref", url: panFileFragmentUrl(base, fileName, "smdl-ua"), videoURL: panFileFragmentUrl(base, fileName, "smdl-ua"),
      customHeaders: { "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1", Referer: "https://pan.quark.cn/" } },
  ];
}
function baiduOriginalResources(url, headers, fileName) {
  return panOriginalResources("百度原画", url, headers, fileName);
}

/* 百度分享 App 直链只留一条最后兜底（v1.3.12：原画正路是
   sharedownload 明文 dlink，转存原画变体和 A/B/C/D 变体已删）。
   pan.baidu.com UA + BDUSS/STOKEN、无 skip-probe。 */
function baiduOriginalHeaders(cookie, ua, skipProbe) {
  var h = {
    "User-Agent": ua || "pan.baidu.com",
    Referer: "https://pan.baidu.com/",
    Cookie: baiduPlayCookie(cookie),
  };
  if (skipProbe) h["X-Forward-Skip-Redirect-Probe"] = "1";
  return h;
}
function baiduPlayResources(cookie, url, fileName) {
  var fragUrl = panFileFragmentUrl(url, fileName, "");
  return [
    { name: "百度原画·备用", url: fragUrl, videoURL: fragUrl, customHeaders: baiduOriginalHeaders(cookie), playerType: "app" },
  ];
}

function panEpisodeName(fileName, idx) {
  var name = smdlStr(fileName).replace(/\.[A-Za-z0-9]{2,5}$/, "").trim();
  return name || "第" + (idx + 1) + "集";
}

/* ---------------- 夸克驱动 ---------------- */

var QUARK_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) quark-cloud-drive/2.5.20 Chrome/100.0.4896.160 Electron/18.3.5.4-b478491100 Safari/537.36 Channel/pckk_other_ch";
var QUARK_API = "https://drive.quark.cn/1/clouddrive/";
var QUARK_QS = "pr=ucpro&fr=pc";

function quarkHeaders(cookie) {
  return { "User-Agent": QUARK_UA, Referer: "https://pan.quark.cn", Origin: "https://pan.quark.cn", Cookie: cookie };
}

async function quarkPost(cookie, path, body, stage, base) {
  try {
    var resp = await Widget.http.post((base || QUARK_API) + path, JSON.stringify(body || {}), {
      headers: Object.assign(quarkHeaders(cookie), { "Content-Type": "application/json" }),
    });
    return smdlParseData(resp) || {};
  } catch (e) {
    throw new Error((stage || "夸克请求") + "失败：" + smdlStr(e && e.message));
  }
}

async function quarkGet(cookie, url, stage) {
  try {
    var resp = await Widget.http.get(url, { headers: quarkHeaders(cookie) });
    return smdlParseData(resp) || {};
  } catch (e) {
    throw new Error((stage || "夸克请求") + "失败：" + smdlStr(e && e.message));
  }
}

async function quarkShareFiles(cookie, link) {
  var idM = /pan\.quark\.cn\/s\/([^|#/?]+)/.exec(link.url);
  if (!idM) throw new Error("夸克分享链接无法识别");
  var shareId = idM[1];
  /* token 现行公开实现走 drive-pc 域名；旧 drive 域名部分分享
     直接 HTTP 404。先 drive-pc，404 再换旧域名；两边都 404
     说明分享本身已失效/被取消，不是接口形态问题 */
  var tokenBody = { pwd_id: shareId, passcode: link.pwd || "" };
  var tokenData;
  try {
    tokenData = await quarkPost(cookie, "share/sharepage/token?" + QUARK_QS,
      tokenBody, "夸克分享token", "https://drive-pc.quark.cn/1/clouddrive/");
  } catch (e1) {
    if (!/HTTP 404|404/.test(smdlStr(e1 && e1.message))) throw e1;
    try {
      tokenData = await quarkPost(cookie, "share/sharepage/token?" + QUARK_QS,
        tokenBody, "夸克分享token");
    } catch (e2) {
      if (/HTTP 404|404/.test(smdlStr(e2 && e2.message))) {
        throw new Error("夸克分享token失败：分享已失效或被取消（HTTP 404）");
      }
      throw e2;
    }
  }
  var stoken = tokenData.data && tokenData.data.stoken;
  if (!stoken) {
    throw new Error("夸克分享 token 获取失败（Cookie 过期或提取码不对）：" +
      smdlStr(tokenData.message || tokenData.code));
  }
  var files = [];
  async function walk(pdirFid, folder) {
    var page = 1;
    var dirs = [];
    for (;;) {
      var url = QUARK_API + "share/sharepage/detail?" + QUARK_QS +
        "&pwd_id=" + shareId +
        "&stoken=" + encodeURIComponent(stoken) +
        "&pdir_fid=" + pdirFid +
        "&force=0&_page=" + page + "&_size=100&_sort=file_type:asc,file_name:asc";
      var data = await quarkGet(cookie, url, "夸克分享目录");
      var list = data.data && data.data.list;
      if (!Array.isArray(list) || !list.length) break;
      list.forEach(function (f) {
        if (f.dir) dirs.push(f);
        else if (f.file && (f.obj_category === "video" || /\.iso$/i.test(f.file_name || ""))) {
          if ((f.size || 0) < 5 * 1024 * 1024) return;
          files.push({
            pan: "quark",
            name: (folder ? folder + "/" : "") + f.file_name,
            shareId: shareId,
            stoken: stoken,
            fid: f.fid,
            fidToken: f.share_fid_token || "",
            size: f.size || 0,
          });
        }
      });
      var total = (data.metadata && data.metadata._total) || list.length;
      if (page * 100 >= total) break;
      page++;
    }
    for (var i = 0; i < dirs.length; i++) {
      await walk(dirs[i].fid, folder ? folder + "/" + dirs[i].file_name : dirs[i].file_name);
    }
  }
  await walk("0", "");
  return files;
}

async function quarkSaveFolder(cookie) {
  var folderName = "SMDL-Rex";
  var listUrl = QUARK_API + "file/sort?" + QUARK_QS +
    "&pdir_fid=0&_page=1&_size=200&_sort=file_type:asc,updated_at:desc";
  var data = await quarkGet(cookie, listUrl);
  var list = (data.data && data.data.list) || [];
  for (var i = 0; i < list.length; i++) {
    if (list[i].file_name === folderName) return list[i].fid;
  }
  var created = await quarkPost(cookie, "file?" + QUARK_QS, {
    pdir_fid: "0", file_name: folderName, dir_path: "", dir_init_lock: false,
  });
  if (created.data && created.data.fid) return created.data.fid;
  throw new Error("夸克转存文件夹创建失败（Cookie 可能过期）");
}

/* 夸克免转存直取（登录态）：把分享凭证交给 file/download 换直链，
   不建文件夹、不转存。公开实现（YunX 免转存取链等）用
   fids/fids_token/pwd_id/stoken 四个字段；个别分享类型服务端仍
   要求先转存，此时这里会失败，由 quarkPlay 按转存模式回退或提示。
   无真实 Cookie 未真机验证。 */
/* 夸克转码线（file/v2/play）：转存后用自有 fid 取；免转存时带
   分享凭证试同一接口，服务端不支持就静默无转码线。REMUX/
   杜比视界 mkv 原画播放器可能解不了，转码线作保底对比。 */
async function quarkTranscodeLines(cookie, fid, shareCred) {
  var body = {
    fid: fid,
    resolutions: "normal,low,high,super,2k,4k",
    supports: "fmp4",
  };
  if (shareCred) {
    body.pwd_id = shareCred.shareId;
    body.stoken = shareCred.stoken || "";
    body.fid_token = shareCred.fidToken || "";
  }
  var play = await quarkPost(cookie, "file/v2/play?" + QUARK_QS, body, "夸克转码");
  var vlist = (play.data && play.data.video_list) || [];
  var labels = { "4k": "夸克转码·超清", "2k": "夸克转码·蓝光", super: "夸克转码·高清", high: "夸克转码·标清", low: "夸克转码·普画", normal: "夸克转码·极速" };
  var headers = panPlayHeaders("quark", cookie);
  var lines = [];
  vlist.forEach(function (v) {
    if (v.accessable && v.video_info && /^https?:\/\//.test(smdlStr(v.video_info.url))) {
      lines.push({
        name: labels[smdlStr(v.resolution).toLowerCase()] || "夸克转码",
        url: v.video_info.url,
        customHeaders: headers,
        playerType: "app",
      });
    }
  });
  /* 高清优先排前，只留最高两档，避免线路刷屏 */
  var rank = { "夸克转码·超清": 0, "夸克转码·蓝光": 1, "夸克转码·高清": 2, "夸克转码·标清": 3, "夸克转码·普画": 4, "夸克转码·极速": 5, "夸克转码": 6 };
  lines.sort(function (a, b) { return (rank[a.name] || 6) - (rank[b.name] || 6); });
  return lines.slice(0, 2);
}


/* v1.3.38 夸克直链探活：裸/全头两形态 Range 0-0，状态写进线路名 */
async function quarkProbeTag(url, headers) {
  var h = headers || {};
  var forms = [
    { label: "裸1B", headers: {} },
    { label: "裸1M", headers: { Range: "bytes=0-1048575" } },
    { label: "裸开", headers: { Range: "bytes=0-" } },
    { label: "UA+Ref1M", headers: { "User-Agent": h["User-Agent"] || "", Referer: h.Referer || "", Range: "bytes=0-1048575" } },
  ];
  var out = [];
  for (var i = 0; i < forms.length; i++) {
    var r = await baiduProbeOne(url, forms[i]);
    out.push(forms[i].label + r.trail.join("→"));
  }
  return "·探活" + out.join("/");
}
async function quarkDirectPlay(cookie, payload) {
  var dl = await quarkPost(cookie, "file/download?" + QUARK_QS, {
    fids: [payload.fid],
    fids_token: [payload.fidToken || ""],
    pwd_id: payload.shareId,
    stoken: payload.stoken || "",
  }, "夸克直取");
  var dlUrl = dl.data && dl.data[0] && dl.data[0].download_url;
  if (!dlUrl) {
    throw new Error("夸克免转存直取失败：" +
      smdlStr(dl.message || dl.msg || dl.code || "未返回直链"));
  }
  var headers = panPlayHeaders("quark", cookie);
  /* 原画直链预跟随重定向拿最终 CDN 地址（同百度 v1.3.14）：
     播放器拉流重定向可能丢 customHeaders 被 CDN 拒。 */
  var finalUrl = dlUrl;
  try { finalUrl = await baiduResolveDlink(dlUrl, headers); } catch (e) { finalUrl = dlUrl; }
  if (!/^https?:\/\//.test(smdlStr(finalUrl))) finalUrl = dlUrl;
  var resources = quarkOriginalResources(finalUrl, headers, payload.name);
  try {
    var qtag = await quarkProbeTag(panNormalizeUrl(finalUrl), headers);
    resources.forEach(function (r) {
      r.name += qtag;
      r.description = "夸克探活" + qtag.replace("·探活", "") + "（裸=无头，全头=带Referer/UA/Cookie）\n" + (r.description || "");
    });
  } catch (e) {}
  try {
    var trans = await quarkTranscodeLines(cookie, payload.fid, payload);
    trans.forEach(function (t) {
      if (t.url !== finalUrl) resources.push(t);
    });
  } catch (e) {}
  return resources;
}

/* 夸克转存播放（旧方式）：转存到 SMDL-Rex 文件夹后取原画+转码线路 */
async function quarkTransferPlay(cookie, payload) {
  var folderId = await quarkSaveFolder(cookie);
  var save = await quarkPost(cookie, "share/sharepage/save?" + QUARK_QS, {
    fid_list: [payload.fid],
    fid_token_list: [payload.fidToken || ""],
    to_pdir_fid: folderId,
    pwd_id: payload.shareId,
    stoken: payload.stoken || "",
    pdir_fid: "0",
    scene: "link",
  });
  var savedFid = "";
  if (save.data && save.data.task_id) {
    /* 无定时器时没有 1 秒间隔，靠请求往返耗时，多试几次 */
    var taskTries = smdlHasTimer() ? 6 : 15;
    for (var i = 0; i < taskTries && !savedFid; i++) {
      var task = await quarkGet(
        cookie,
        QUARK_API + "task?" + QUARK_QS + "&task_id=" + save.data.task_id + "&retry_index=" + i
      );
      var tops = task.data && task.data.save_as && task.data.save_as.save_as_top_fids;
      if (tops && tops.length) savedFid = tops[0];
      else await smdlDelay(1000);
    }
  }
  if (!savedFid) throw new Error("夸克转存失败（空间不足或 Cookie 过期）");
  var headers = panPlayHeaders("quark", cookie);
  var resources = [];
  try {
    var dl = await quarkPost(cookie, "file/download?" + QUARK_QS, { fids: [savedFid] }, "夸克直取");
    var dlUrl = dl.data && dl.data[0] && dl.data[0].download_url;
    if (dlUrl) {
      var finalUrl = dlUrl;
      try { finalUrl = await baiduResolveDlink(dlUrl, headers); } catch (e) { finalUrl = dlUrl; }
      if (!/^https?:\/\//.test(smdlStr(finalUrl))) finalUrl = dlUrl;
      quarkOriginalResources(finalUrl, headers, payload.name).forEach(function (r) { resources.push(r); });
    }
  } catch (e) {}
  try {
    var trans = await quarkTranscodeLines(cookie, savedFid, null);
    trans.forEach(function (t) { resources.push(t); });
  } catch (e) {}
  if (!resources.length) throw new Error("夸克未返回播放地址（转存成功但取链失败）");
  return resources;
}

async function quarkPlay(settings, payload) {
  var cookie = panCookieFor(settings, "quark");
  if (!cookie) throw new Error("请先在模块全局参数里填夸克 Cookie");
  var mode = panTransferMode(settings);
  if (mode === "neverTransfer") {
    try {
      return await quarkDirectPlay(cookie, payload);
    } catch (e) {
      throw new Error("夸克需转存才能播，已按设置不转存（" + e.message +
        "）。想播就把全局参数「转存模式」改成不转存优先或允许转存兜底");
    }
  }
  if (mode === "allowTransfer") {
    try {
      return await quarkTransferPlay(cookie, payload);
    } catch (e) {
      return quarkDirectPlay(cookie, payload);
    }
  }
  /* directFirst（默认）：先免转存直取，失败才转存兜底 */
  try {
    return await quarkDirectPlay(cookie, payload);
  } catch (e) {
    return quarkTransferPlay(cookie, payload);
  }
}

/* ---------------- 百度驱动 ---------------- */

var BAIDU_API = "https://pan.baidu.com";
/* v1.3.65 百度解析阶段标记（百度候选串行，单值即当前卡点） */
var smdlBaiduStage = "";
var BAIDU_CHANNEL = "chunlei";
var BAIDU_APP_ID = "250528";
var BAIDU_VIEW_MODE = "1";
var BAIDU_WEB_UA = SMDL_UA;
var BAIDU_APP_UA = "netdisk;P2SP;2.2.91.136;android-android;";
var BAIDU_MEDIA_UA =
  "netdisk;1.4.2;22021211RC;android-android;12;JSbridge4.4.0;jointBridge;1.1.0;";

function baiduParseShare(link) {
  var m = /pan\.baidu\.com\/(?:s\/([^?&#]+)|share\/init\?surl=([^&]+))/.exec(link.url);
  if (!m) return null;
  var surl = m[1] || m[2];
  return {
    surl: surl,
    shorturl: surl.charAt(0) === "1" && surl.length > 1 ? surl.slice(1) : surl,
    fromInit: !!m[2],
    pwd: link.pwd || "",
    url: link.url,
  };
}

function baiduCookieWithBdclnd(cookie, bdclnd) {
  if (!bdclnd) {
    /* BDCLND 是单个分享的凭证，用户 cookie 里残留的旧 BDCLND
       属于别的分享，带上会让目录/sharedownload 校验对不上 */
    return smdlStr(cookie).replace(/BDCLND=[^;]*;?\s*/g, "").replace(/;\s*$/, "");
  }
  var pair = "BDCLND=" + bdclnd;
  if (!cookie) return pair;
  if (/BDCLND=/.test(cookie)) return cookie.replace(/BDCLND=[^;]*/, pair);
  return cookie + "; " + pair;
}

async function baiduRandsk(cookie, share) {
  if (!share.pwd) return "";
  /* 用户配方：POST share/verify?surl={shorturl}&pwd={pwd}，shorturl
     是 /s/ 后那段（share.surl），表单 pwd/vcode/vcode_str，桌面
     Chrome UA + Referer 分享链接 + 登录 cookie（剥残留旧 BDCLND）。
     响应 randsk 即 sekey/BDCLND。surl 形态不对时再试去 1 前缀形态。 */
  var forms = [share.surl];
  if (share.shorturl && share.shorturl !== share.surl) forms.push(share.shorturl);
  var lastErr = "";
  for (var i = 0; i < forms.length; i++) {
    var body = "pwd=" + encodeURIComponent(share.pwd) + "&vcode=&vcode_str=";
    var resp = await Widget.http.post(
      "https://pan.baidu.com/share/verify?surl=" + encodeURIComponent(forms[i]) +
        "&pwd=" + encodeURIComponent(share.pwd),
      body,
      {
        headers: {
          "User-Agent": BAIDU_WEB_UA,
          Referer: share.url,
          Cookie: baiduCookieWithBdclnd(cookie, ""),
          "Content-Type": "application/x-www-form-urlencoded",
        },
      }
    );
    var data = smdlParseData(resp) || {};
    share._verifyDiag = "verify errno=" + smdlStr(data.errno == null ? 0 : data.errno) +
      (data.errmsg ? " " + smdlStr(data.errmsg) : "");
    if (data.randsk) return data.randsk;
    lastErr = "errno=" + smdlStr(data.errno) +
      (data.errmsg ? " " + smdlStr(data.errmsg) : "") + baiduErrnoHint(data.errno);
  }
  throw new Error("百度提取码校验失败 " + lastErr);
}
function baiduErrnoHint(errno) {
  var hints = {
    "-21": "（分享已失效/被取消，换一条资源）",
    "116": "（分享不存在/已失效，换一条资源）",
    "2": "（链接失效/不存在，或新版短链旧流程参数不被接受）",
    "-9": "（提取码不对或缺 BDCLND 校验）",
    "-10": "（提取码不对）",
    "-12": "（提取码不对）",
    "-6": "（未登录，百度 Cookie 过期，重新填 Cookie）",
    "-20": "（触发验证码风控，去网页端验证后重试）",
    "132": "（触发风控验证，去网页端完成验证后重试）",
    "118": "（没有下载权限）",
    "9019": "（need verify：BDUSS 失效/账号需验证，去网页端完成验证后刷新 Cookie；百度分享下载可能要求 SVIP）",
  };
  return hints[smdlStr(errno)] || "";
}

async function baiduSharePage(cookie, share, bdclnd, url) {
  var resp = await Widget.http.get(url, {
    headers: {
      "User-Agent": BAIDU_WEB_UA,
      Referer: "https://pan.baidu.com",
      Cookie: baiduCookieWithBdclnd(cookie, bdclnd),
    },
  });
  return smdlParseData(resp) || {};
}

/* 新版 /s/ 短链目录（公开实现 LeLeDownload/baiduwp-php 形态）：
   2024 年后 /s/、/e/ 短链不再走 share/list+verify 旧流程，旧流程
   返回 errno=2。POST share/wxlist（channel=weixin）body
   shorturl/dir/root/pwd/page/num/order，响应 data 含
   uk/shareid/seckey/list。/s/ 用 surl 本身，share/init 旧链用
   1 前缀。errno 2=链接失效/不存在，-9/-10/-12=提取码错误。 */
async function baiduWxListFiles(cookie, share) {
  var apiShorturl = share.fromInit ? "1" + share.surl : share.surl;
  var files = [];
  var uk = "";
  var shareid = "";
  var seckey = "";
  async function collect(dir, folder) {
    var body = "shorturl=" + encodeURIComponent(apiShorturl) +
      "&dir=" + encodeURIComponent(dir || "") +
      "&root=" + (dir ? "0" : "1") +
      "&pwd=" + encodeURIComponent(share.pwd || "") +
      "&page=1&num=1000&order=time";
    var resp = await Widget.http.post(
      "https://pan.baidu.com/share/wxlist?channel=weixin&version=2.2.2&clienttype=25&web=1",
      body,
      {
        headers: {
          "User-Agent": "netdisk",
          Referer: "https://pan.baidu.com/disk/home",
          Cookie: baiduCookieWithBdclnd(cookie, ""),
          "Content-Type": "application/x-www-form-urlencoded",
          "X-Requested-With": "XMLHttpRequest",
        },
      }
    );
    var data = smdlParseData(resp) || {};
    var d = data.data || {};
    if (Number(data.errno) !== 0 || !Array.isArray(d.list)) {
      throw new Error("百度分享目录获取失败(wxlist) errno=" + smdlStr(data.errno) +
        (data.errmsg ? " " + smdlStr(data.errmsg) : "") + baiduErrnoHint(data.errno));
    }
    if (d.uk) uk = d.uk;
    if (d.shareid) shareid = d.shareid;
    if (d.seckey) seckey = smdlStr(d.seckey);
    var dirs = [];
    d.list.forEach(function (f) {
      var isDir = String(f.category) === "6" || f.isdir === 1 || f.isdir === "1";
      if (isDir) dirs.push(f);
      else if (String(f.category) === "1" || /\.(mkv|mp4|avi|mov|wmv|flv|ts|m4v|webm)$/i.test(smdlStr(f.server_filename))) {
        files.push({
          pan: "baidu",
          name: (folder ? folder + "/" : "") + (f.server_filename || smdlStr(f.path).split("/").pop()),
          path: f.path,
          uk: uk,
          shareid: shareid,
          fsid: f.fs_id || f.fsid,
          size: Number(f.size) || 0,
          surl: share.surl,
          pwd: share.pwd,
          seckey: seckey,
        });
      }
    });
    for (var i = 0; i < dirs.length; i++) {
      var dirName = smdlStr(dirs[i].path).split("/").filter(Boolean).pop() || "";
      await collect(dirs[i].path, folder ? folder + "/" + dirName : dirName);
    }
  }
  await collect("", "");
  files.forEach(function (f) { f.uk = uk; f.shareid = shareid; if (seckey) f.seckey = seckey; });
  return files;
}

async function baiduShareFiles(cookie, link) {
  var share = baiduParseShare(link);
  if (!share) throw new Error("百度分享链接无法识别");
  try {
    return await baiduShareFilesLegacy(cookie, share);
  } catch (e) {
    /* errno=2：新版短链旧流程不被接受或链接失效，改 wxlist 再判；
       其他错误（-21 死链/提取码）直接抛，不多打接口 */
    if (!/errno=2(?![0-9])/.test(smdlStr(e && e.message))) throw e;
    return baiduWxListFiles(cookie, share);
  }
}

async function baiduShareFilesLegacy(cookie, share) {
  var bdclnd = await baiduRandsk(cookie, share);
  var files = [];
  var uk = "";
  var shareid = "";
  async function collect(url, folder) {
    var dirs = [];
    for (var page = 1; ; page++) {
      var pageUrl = url.replace(/([?&]page=)\d+/, "$1" + page);
      var data = await baiduSharePage(cookie, share, bdclnd, pageUrl);
      if (data.errno !== 0 || !Array.isArray(data.list)) {
        throw new Error("百度分享目录获取失败 errno=" + smdlStr(data.errno) +
          (data.errmsg ? " " + smdlStr(data.errmsg) : "") + baiduErrnoHint(data.errno));
      }
      if (data.uk) uk = data.uk;
      if (data.share_id) shareid = data.share_id;
      data.list.forEach(function (f) {
        var cat = String(f.category);
        if (cat === "6") dirs.push(f);
        else if (cat === "1") {
          files.push({
            pan: "baidu",
            name: (folder ? folder + "/" : "") + (f.server_filename || smdlStr(f.path).split("/").pop()),
            path: f.path,
            uk: uk,
            shareid: shareid,
            fsid: f.fs_id || f.fsid,
            size: Number(f.size) || 0,
            surl: share.surl,
            pwd: share.pwd,
            seckey: bdclnd,
          });
        }
      });
      if (data.list.length < 100) break;
    }
    for (var i = 0; i < dirs.length; i++) {
      var dirName = smdlStr(dirs[i].path).split("/").filter(Boolean).pop() || "";
      var subUrl = "https://pan.baidu.com/share/list?is_from_web=true&uk=" + uk +
        "&shareid=" + shareid +
        "&order=name&desc=0&showempty=0&view_mode=1&page=1&num=100&dir=" +
        encodeURIComponent(dirs[i].path) +
        "&channel=chunlei&web=1&app_id=250528";
      await collect(subUrl, folder ? folder + "/" + dirName : dirName);
    }
  }
  await collect(
    "https://pan.baidu.com/share/list?web=5&app_id=250528&desc=1&showempty=0&page=1&num=100&order=time&shorturl=" +
      share.shorturl + "&root=1&view_mode=1&channel=chunlei&web=1&clienttype=0",
    ""
  );
  files.forEach(function (f) { f.uk = uk; f.shareid = shareid; });
  return files;
}

async function baiduUid(cookie) {
  /* DLNA 签名要账号数字 uid（用户配方）：只走 mbd.baidu.com
     用户信息接口，响应 data.fields.uid。不要用 gettemplatevariable
     的 uk 冒充，取不到 uid 签名必错。 */
  var fields = encodeURIComponent(
    '["bg_image","member","uid","avatar","avatar_member"]');
  var resp = await Widget.http.get(
    "https://mbd.baidu.com/userx/v1/info/get?appname=baiduboxapp&fields=" +
      fields + "&client&clientfrom&lang=zh-cn&tpl&ttt",
    { headers: { "User-Agent": BAIDU_WEB_UA, Cookie: cookie } }
  );
  var data = smdlParseData(resp) || {};
  var uid = data.data && data.data.fields && data.data.fields.uid;
  if (uid == null || uid === "") {
    throw new Error("百度 UID 获取失败（mbd 用户信息接口没取到 uid，Cookie 需含有效 BDUSS）");
  }
  return String(uid);
}

/* 百度转码线（v1.3.9）：原画 pcs 直链真机两条头都黑屏（4K 高码
   大文件，非会员限速/编码都可能），改给转码 m3u8 排前面。
   分享文件走网页播放器的 share/streaming（公开实现/同系 TeraBox
   播放页同形）：uk/shareid/fid/type/sign/timestamp/jsToken，
   sign/timestamp 从 share/tplconfig 取，jsToken 从分享页 HTML 取，
   type 用 M3U8_AUTO_720/480（通用 HLS ts，官方开放平台同名枚举；
   M3U8_FLV_264_480 是私有 flv 协议不用）。构造后先请求一条验证
   返回 #EXTM3U 才列线，避免给假线。转存后文件走 api/mediainfo
   多档 type（AUTO_1080/720/480）取 dlink。未真机验证。 */
function baiduSekey(bdclnd) {
  var v = smdlStr(bdclnd);
  try { return decodeURIComponent(v); } catch (e) { return v; }
}
function baiduStreamResource(cookie, name, url) {
  return {
    name: name,
    url: url,
    customHeaders: panPlayHeaders("baidu", cookie),
    playerType: "app",
  };
}
/* 百度原画正路（v1.3.12 用户配方）：sharedownload 拿明文 dlink，
   不转存、不用本地代理。sign/timestamp 每次现取 tplconfig 不缓存；
   sekey 必须是 randsk(BDCLND) 的 URL 解码值；bdstoken 拿不到传
   空串不卡死。clienttype=12 失败再试 clienttype=0（多带
   primaryid/uk/product=share）。播放头：netdisk;P2SP UA + 登录
   Cookie（含 BDCLND）+ Referer pan.baidu.com。 */
/* 预跟随重定向（v1.3.14）：dlink 是签名链，播放器拉流时重定向
   可能丢 customHeaders 被 CDN 拒（真机 0KB/s）。返回前先用
   Widget.http 带播放头 + Range: bytes=0-0（只取 1 字节，不下
   整文件）、allow_redirects:false 请求 dlink 拿 Location，
   跟到最终 CDN 地址再返回，播放头不变。拿不到 Location（宿主
   不回响应头/已是最终地址/请求失败）就退回原 dlink。 */
function baiduLocationOf(resp) {
  if (!resp) return "";
  var bags = [resp.headers, resp.header, resp.responseHeaders,
    resp.response && resp.response.headers];
  for (var i = 0; i < bags.length; i++) {
    var h = bags[i];
    if (!h) continue;
    var v = h.location || h.Location || h.LOCATION;
    if (Array.isArray(v)) v = v[0];
    if (v) return smdlStr(v);
  }
  return smdlStr(resp.location || resp.redirectUrl || "");
}
async function baiduResolveDlink(dlink, playHeaders) {
  return (await baiduResolveDlinkInfo(dlink, playHeaders)).url;
}
async function baiduResolveDlinkInfo(dlink, playHeaders) {
  /* 预跟随只是优化：任何失败（HTTP 403/404/400、宿主不回响应头、
     Location 异常）都静默退回原直链，绝不抛错拖垮候选。
     返回 {url, followed, note}，note 供诊断注明是否拿到 Location */
  var url = dlink;
  var probe = "失败";
  var note = "预跟随未拿到Location（宿主不回响应头或已是最终地址），退回dlink";
  try {
    var reqHeaders = {};
    Object.keys(playHeaders || {}).forEach(function (k) {
      if (k !== "X-Forward-Skip-Redirect-Probe") reqHeaders[k] = playHeaders[k];
    });
    if (!reqHeaders.Range) reqHeaders.Range = "bytes=0-0";
    for (var hop = 0; hop < 3; hop++) {
      var resp;
      try {
        resp = await Widget.http.get(url, {
          headers: reqHeaders,
          allow_redirects: false,
        });
      } catch (e) {
        var em = /\b([1-5]\d\d)\b/.exec(smdlStr(e && e.message || e));
        if (em) probe = em[1];
        break;
      }
      var status = Number(resp && (resp.status != null ? resp.status : resp.statusCode)) || 0;
      if (status) probe = String(status);
      if (status >= 400) break;
      var loc = "";
      try { loc = baiduLocationOf(resp); } catch (e) { break; }
      if (!loc) break;
      if (loc.charAt(0) === "/") {
        var m = /^(https?:\/\/[^\/]+)/.exec(url);
        if (!m) break;
        loc = m[1] + loc;
      }
      if (loc === url || !/^https?:\/\//.test(loc)) break;
      url = loc;
    }
  } catch (e) {
    return { url: dlink, followed: false, note: note, probe: probe };
  }
  if (url !== dlink) note = "预跟随已拿到最终地址";
  return { url: url, followed: url !== dlink, note: note, probe: probe };
}
async function baiduShareStreamingLines(cookie, share, payload, bdclnd) {
  var sign = "";
  var timestamp = "";
  var jsToken = "";
  try {
    /* 公开实现（ym-pan 等）：tplconfig 取 sign/timestamp 要剥掉
       BDUSS 的登录会话，只留 BDCLND，否则 sign 与分享场景对不上 */
    var tplCookie = baiduCookieWithBdclnd(
      cookie.replace(/BDUSS=[^;]*;?\s*/g, "").replace(/STOKEN=[^;]*;?\s*/g, ""),
      bdclnd
    );
    var tresp = await Widget.http.get(
      "https://pan.baidu.com/share/tplconfig?fields=sign,timestamp" +
        "&channel=chunlei&web=1&app_id=250528&clienttype=0",
      {
        headers: {
          "User-Agent": BAIDU_WEB_UA,
          Referer: share.url,
          Cookie: tplCookie,
        },
      }
    );
    var tdata = smdlParseData(tresp) || {};
    var td = tdata.data || tdata;
    sign = td.sign || "";
    timestamp = td.timestamp || "";
    jsToken = td.jsToken || td.jstoken || "";
  } catch (e) {}
  if (!jsToken || !sign) {
    try {
      var presp = await Widget.http.get(
        share.url + (share.pwd ? "?pwd=" + encodeURIComponent(share.pwd) : ""),
        {
          headers: {
            "User-Agent": BAIDU_WEB_UA,
            Cookie: baiduCookieWithBdclnd(cookie, bdclnd),
          },
        }
      );
      var html = smdlStr(smdlParseData(presp));
      var pick = function (key) {
        var m = new RegExp("[\"']?" + key + "[\"']?\\s*[:=]\\s*[\"']([^\"']+)[\"']").exec(html);
        return m ? m[1] : "";
      };
      jsToken = jsToken || pick("jsToken");
      sign = sign || pick("sign");
      timestamp = timestamp || pick("timestamp");
    } catch (e) {}
  }
  if (!sign || !timestamp) return [];
  /* share/streaming 同系公开实现（TeraBox 播放页）实际只有
     M3U8_FLV_264_480 一档，AUTO_* 是自有文件 mediainfo 的档位；
     逐档验证，FLV 分片能否播以真机为准 */
  var types = [
    { type: "M3U8_AUTO_720", name: "百度转码·高清" },
    { type: "M3U8_AUTO_480", name: "百度转码·标清" },
    { type: "M3U8_AUTO_360", name: "百度转码·流畅" },
    { type: "M3U8_FLV_264_480", name: "百度转码·标清" },
  ];
  var lines = types.map(function (t) {
    var url = "https://pan.baidu.com/share/streaming?uk=" +
      encodeURIComponent(payload.uk) +
      "&shareid=" + encodeURIComponent(payload.shareid) +
      "&type=" + t.type +
      "&fid=" + encodeURIComponent(payload.fsid) +
      "&sign=" + encodeURIComponent(sign) +
      "&timestamp=" + encodeURIComponent(timestamp) +
      (jsToken ? "&jsToken=" + encodeURIComponent(jsToken) : "") +
      (bdclnd ? "&sekey=" + encodeURIComponent(baiduSekey(bdclnd)) : "") +
      "&esl=1&isplayer=1&ehps=1&clienttype=0&app_id=250528&web=1&channel=chunlei";
    return baiduStreamResource(cookie, t.name, url);
  });
  /* 验证第一条真返回 m3u8 才列线；720 不行再验 480 */
  for (var i = 0; i < lines.length; i++) {
    try {
      var vresp = await Widget.http.get(lines[i].url, {
        headers: {
          "User-Agent": BAIDU_WEB_UA,
          Referer: share.url,
          Cookie: baiduCookieWithBdclnd(cookie, bdclnd),
        },
      });
      if (smdlStr(smdlParseData(vresp)).indexOf("#EXTM3U") >= 0) {
        return lines.slice(i);
      }
    } catch (e) {}
  }
  return [];
}
async function baiduMediainfoLines(cookie, savedPath, bdclnd) {
  var types = [
    { type: "M3U8_AUTO_1080", name: "百度转码·超清" },
    { type: "M3U8_AUTO_720", name: "百度转码·高清" },
    { type: "M3U8_AUTO_480", name: "百度转码·标清" },
  ];
  var path = savedPath.charAt(0) === "/" ? savedPath : "/" + savedPath;
  var jobs = types.map(function (t) {
    return Widget.http.get(
      "https://pan.baidu.com/api/mediainfo?type=" + t.type +
        "&path=" + encodeURIComponent(path) +
        "&clienttype=80&origin=dlna",
      {
        headers: {
          "User-Agent": BAIDU_MEDIA_UA,
          Referer: "https://pan.baidu.com",
          Cookie: baiduCookieWithBdclnd(cookie, bdclnd),
        },
      }
    ).then(function (resp) {
      var data = smdlParseData(resp) || {};
      var dlink = (data.info && data.info.dlink) || data.dlink;
      return dlink ? baiduStreamResource(cookie, t.name, dlink) : null;
    }).catch(function () { return null; });
  });
  var lines = (await Promise.all(jobs)).filter(Boolean);
  var seen = {};
  return lines.filter(function (r) {
    if (seen[r.url]) return false;
    seen[r.url] = 1;
    return true;
  });
}
/* 百度原画 DLNA 通道（v1.3.17 用户配方，实测非 SVIP 可用）：
   安卓 App share/list + origin=dlna，rand 签名 =
   SHA1(SHA1(BDUSS) + uid + 固定串 + time毫秒 + devuid + 版本串)，
   sekey 用 randsk（原值优先，失败再试解码值），netdisk;P2SP UA
   + 登录 cookie（含 BDCLND）。errno=0 的 list[0].dlink 即原画，
   播放带同样 netdisk UA。BDUSS 只在代码内解析使用，不输出。 */
var BAIDU_DLNA_DEVUID = "73CED981D0F186D12BC18CAE1684FFD5|VSRCQTF6W";
/* 编码形态指纹：只报形态不报原值，查二次编码/解码 */
function baiduEncForm(v) {
  v = smdlStr(v);
  if (!v) return "空";
  var parts = [];
  if (/%2B/i.test(v)) parts.push("%2B");
  if (/%2F/i.test(v)) parts.push("%2F");
  if (/%3D/i.test(v)) parts.push("%3D");
  if (/%252/i.test(v)) parts.push("双重编码%252");
  if (v.indexOf("+") >= 0) parts.push("裸+");
  if (v.indexOf("/") >= 0) parts.push("裸/");
  if (v.indexOf("=") >= 0) parts.push("裸=");
  if (v.indexOf("|") >= 0) parts.push("裸|");
  if (/%7C/i.test(v)) parts.push("%7C");
  return (parts.length ? parts.join("/") : "纯字面") + "·长" + v.length;
}
function baiduDlinkFingerprint(dlink) {
  var host = (/^https?:\/\/([^\/?#]+)/.exec(dlink) || [])[1] || "?";
  function param(name) {
    var m = new RegExp("[?&]" + name + "=([^&#]*)").exec(dlink);
    return m ? m[1] : "";
  }
  var dstime = Number(param("dstime")) || 0;
  var skew = dstime ? Math.round(Date.now() / 1000) - dstime : null;
  return host +
    " dstime差=" + (skew == null ? "无" : skew + "秒") +
    " sign=" + baiduEncForm(param("sign")) +
    " devuid=" + baiduEncForm(param("devuid")) +
    " origin=" + (param("origin") || "无") +
    " clienttype=" + (param("clienttype") || "无");
}

/* v1.3.35 dlink 参数规范编码：sign/devuid 先解码再 encodeURIComponent，
   防宿主 Widget.http 对裸 / = | 的二次处理弄坏签名 */
function baiduNormalizeDlink(dlink) {
  return smdlStr(dlink).replace(/([?&](?:sign|devuid)=)([^&#]*)/g, function (m, pre, v) {
    var d = v;
    try { d = decodeURIComponent(v); } catch (e) {}
    return pre + encodeURIComponent(d);
  });
}
async function baiduDlnaDlink(cookie, payload, bdclnd) {
  var loginCookie = baiduCookieWithBdclnd(cookie, bdclnd);
  /* BDUSS 用 cookie 里原文，不解码；内层 SHA1 十六进制小写再拼 */
  var bdussM = /(?:^|;\s*)BDUSS=([^;]+)/.exec(smdlStr(cookie));
  var bduss = bdussM ? bdussM[1].trim() : "";
  if (!bduss) throw new Error("DLNA Cookie里缺BDUSS");
  var uid = await baiduUid(loginCookie);
  var time = String(Date.now());
  var rand = smdlSha1(
    smdlSha1(bduss) + uid + "ebrcUYiuxaZv2XGu7KIYKxUrqfnOfpDF" + time +
      BAIDU_DLNA_DEVUID + "11.30.2ae5821440fab5e1a61a025f014bd8972"
  );
  /* sekey 单次编码：randsk/BDCLND 本身是编码形态（含 %2B/%3D），
     直接 encodeURIComponent 会双重编码（%252B）导致 sign error 探活403。
     先解码再编码，净效果单次编码；devuid 裸 | 直接拼不编码，
     与核心实现一致（v1.3.32） */
  var sekeyRaw = smdlStr(bdclnd); /* v1.3.33 原值直拼，不做 decode/encode 往返（与核心一致） */
  var url = BAIDU_API + "/share/list?shareid=" + encodeURIComponent(payload.shareid) +
    "&uk=" + encodeURIComponent(payload.uk) +
    "&fid=" + encodeURIComponent(payload.fsid) +
    "&sekey=" + sekeyRaw +
    "&origin=dlna&devuid=" + BAIDU_DLNA_DEVUID +
    "&clienttype=1&channel=android_12_zhao_bd-netdisk_1024266h" +
    "&version=11.30.2&time=" + time + "&rand=" + rand;
  var resp = await Widget.http.get(url, {
    headers: { "User-Agent": BAIDU_APP_UA, Cookie: loginCookie },
  });
  var data = smdlParseData(resp) || {};
  var item = data.list && data.list[0];
  var dlink = (item && (item.dlink || item.link)) || "";
  var diag = "uid已取到(" + smdlStr(uid).length + "位)；DLNA errno=" + smdlStr(data.errno) +
    (data.errmsg ? " " + smdlStr(data.errmsg) : "") +
    "；sekey形态=" + baiduEncForm(sekeyRaw) +
    (dlink ? "；dlink指纹=" + baiduDlinkFingerprint(dlink) : "");
  if (data.errno === 0 && dlink && /^https?:\/\//.test(dlink)) {
    return { dlink: baiduNormalizeDlink(dlink), rawDlink: dlink, diag: diag };
  }
  throw new Error("DLNA errno=" + smdlStr(data.errno) +
    (data.errmsg ? " " + smdlStr(data.errmsg) : "") +
    (data.errno === 0 ? " 无dlink" : "") + baiduErrnoHint(data.errno));
}
function baiduDlnaPlayHeaders(cookie, bdclnd) {
  return {
    "User-Agent": BAIDU_APP_UA,
    Referer: "https://pan.baidu.com/",
    Cookie: baiduCookieWithBdclnd(cookie, bdclnd),
    "X-Forward-Skip-Redirect-Probe": "1",
  };
}
/* 多形态探活（v1.3.30）：真机全头探活403、用户实测裸拉206，
   说明播放头本身可能触发拒绝。四形态依次试原始 dlink：
   ①裸拉无头 ②只 netdisk UA ③UA+Referer ④全头含 cookie，
   每形态 Range bytes=0-0 手动跟重定向，状态链区分原始 dlink
   与最终地址（查预跟随后 sign 是否失效）。播放头选用最完整
   成功形态：全头通就全头，全头403 而裸拉206 就不带头。 */
function baiduProbeForms(cookie, bdclnd) {
  return [
    { key: "bare", label: "裸", headers: {} },
    { key: "ua", label: "UA", headers: { "User-Agent": BAIDU_APP_UA } },
    {
      key: "uaRef",
      label: "UA+Referer",
      headers: { "User-Agent": BAIDU_APP_UA, Referer: "https://pan.baidu.com/" },
    },
    {
      key: "full",
      label: "全头",
      headers: {
        "User-Agent": BAIDU_APP_UA,
        Referer: "https://pan.baidu.com/",
        Cookie: baiduCookieWithBdclnd(cookie, bdclnd),
      },
    },
  ];
}
async function baiduProbeOne(dlink, form) {
  var url = dlink;
  var trail = [];
  var status = "失败";
  var errBody = "";
  for (var hop = 0; hop < 4; hop++) {
    var reqHeaders = {};
    Object.keys(form.headers || {}).forEach(function (k) {
      reqHeaders[k] = form.headers[k];
    });
    if (!reqHeaders.Range) reqHeaders.Range = "bytes=0-0";
    var resp;
    try {
      resp = await Widget.http.get(url, {
        headers: reqHeaders,
        allow_redirects: false,
      });
    } catch (e) {
      var em = /\b([1-5]\d\d)\b/.exec(smdlStr(e && e.message || e));
      status = em ? em[1] : "失败";
      /* 宿主对 403 抛错时响应体在 error 各字段里，旧版只取状态码
         把 error_code 丢了；逐处捞，捞不到就报 error 键名 */
      try {
        var cand = [
          e && e.response && e.response.data,
          e && e.response && e.response.body,
          e && e.data, e && e.body,
          e && e.responseText,
        ];
        for (var ci = 0; ci < cand.length; ci++) {
          if (cand[ci] != null && smdlStr(cand[ci])) {
            errBody = smdlStr(cand[ci]).slice(0, 160);
            break;
          }
        }
        if (!errBody && e && typeof e === "object") {
          errBody = "无响应体，error键=" + Object.keys(e).join(",").slice(0, 80) +
            (e.message ? " msg=" + smdlStr(e.message).slice(0, 80) : "");
        }
      } catch (e2) {}
      trail.push(status);
      break;
    }
    var loc = "";
    try { loc = baiduLocationOf(resp); } catch (e) {}
    var code = Number(resp && (resp.status != null ? resp.status : resp.statusCode)) || 0;
    if (code >= 400) { try { var bd = smdlStr(resp && (resp.data != null ? resp.data : resp.body)); if (bd) errBody = bd.slice(0, 160); } catch (e) {} }
    if (!code) code = loc ? 302 : 200;
    status = String(code);
    trail.push(status);
    if (code >= 400 || !loc) break;
    if (loc.charAt(0) === "/") {
      var m = /^(https?:\/\/[^\/]+)/.exec(url);
      if (!m) break;
      loc = m[1] + loc;
    }
    if (loc === url || !/^https?:\/\//.test(loc)) break;
    url = loc;
  }
  return {
    key: form.key,
    label: form.label,
    headers: form.headers || {},
    status: status,
    trail: trail,
    finalUrl: url,
    followed: url !== dlink,
    errBody: errBody,
    success: status === "200" || status === "206" || status === "302", /* v1.3.36 302=签名有效重定向CDN */
  };
}
async function baiduProbeDlink(dlink, cookie, bdclnd) {
  var forms = baiduProbeForms(cookie, bdclnd);
  /* v1.3.65 四形态并行探活：旧版串行逐形态跟重定向，百度解析
     本就多步，串行探活常把整条百度候选拖过聚合等待窗口，
     结果百度线被静默丢弃（2026-12-20《嫁金钗》实证）。 */
  var results = [];
  for (var fi = 0; fi < forms.length; fi++) {
    results.push(await baiduProbeOne(dlink, forms[fi]));
    if (results[fi].success) break;
  }
  while (results.length < forms.length) {
    var f0 = forms[results.length];
    results.push({ key: f0.key, label: f0.label, headers: f0.headers || {},
      status: "跳过", trail: ["跳过"], finalUrl: dlink, followed: false,
      errBody: "", success: false });
  }
  /* 最完整成功形态优先：全头 > UA+Referer > UA > 裸 */
  var best = null;
  for (var j = results.length - 1; j >= 0; j--) {
    if (results[j].success) { best = results[j]; break; }
  }
  var chosen = best || results[results.length - 1];
  var detail = results.map(function (r) {
    return r.label + "=" + r.trail.join("→") +
      "@" + (r.followed ? "最终地址" : "原始dlink");
  }).join("；");
  var firstBody = "";
  results.forEach(function (r) { if (!firstBody && r.errBody) firstBody = r.errBody; });
  if (firstBody) detail += "；响应体=" + firstBody.replace(/\s+/g, " ");
  var note = best
    ? (best.followed
      ? "播放地址=预跟随最终地址（" + best.label + "探活" + best.status + "）"
      : "播放地址=原始dlink（" + best.label + "探活" + best.status + "，未重定向）")
    : "四形态探活均未206，播放地址退回原始dlink";
  return {
    results: results,
    best: best,
    chosen: chosen,
    bare: results[0],
    tag: "·探活" + chosen.status + "（" + chosen.label + "）",
    detail: detail,
    note: note,
    url: best ? best.finalUrl : dlink,
  };
}
/* 同分享最小视频文件挂到 payload（诊断小文件线用）：
   size 已知且比当前文件小才挂，无小文件不挂不报错 */
function baiduAttachSmallFile(files, file) {
  if (!file || file.pan !== "baidu") return file;
  var best = null;
  (files || []).forEach(function (f) {
    if (!f || smdlStr(f.fsid) === smdlStr(file.fsid)) return;
    var size = Number(f.size) || 0;
    if (!size) return;
    if (Number(file.size) && size >= Number(file.size)) return;
    if (!best || size < Number(best.size)) best = f;
  });
  if (best) {
    file.smallFsid = best.fsid;
    file.smallName = best.name || "";
    file.smallSize = Number(best.size) || 0;
  }
  return file;
}
async function baiduDlnaOriginal(cookie, share, payload, bdclnd) {
  smdlBaiduStage = "DLNA取链";
  var dlnaRes = await baiduDlnaDlink(cookie, payload, bdclnd);
  var dlink = dlnaRes.dlink;
  var dlnaDiag = (share && share._verifyDiag ? share._verifyDiag + "；" : "") +
    dlnaRes.diag;
  /* 四形态探活原始 dlink，播放头/播放地址按最完整成功形态：
     全头通带全头，裸拉通主线不带头；均未通退回全头+原始dlink */
  var probe = null;
  smdlBaiduStage = "探活";
  /* v1.3.68 不探活：规范编码 dlink 直接出线，探活在圈X下403/挂起
     反而拖死聚合；播放器拉流即验证 */
  probe = { best: { label: "直出" }, chosen: { key: "full", label: "全头",
    headers: baiduProbeForms(cookie, bdclnd)[3].headers, status: "直出" },
    bare: { status: "直出" }, tag: "·直出", detail: "未探活直出",
    note: "规范编码dlink直出", url: dlink };
  if (!probe) {
    var forms = baiduProbeForms(cookie, bdclnd);
    probe = {
      best: null,
      chosen: { key: "full", label: "全头", headers: forms[3].headers, status: "失败" },
      bare: { status: "失败" },
      tag: "·探活失败（全头）",
      detail: "探活未执行",
      note: "探活未执行，播放地址退回原始dlink",
      url: dlink,
    };
  }
  if (!probe.best && dlnaRes.rawDlink && dlnaRes.rawDlink !== dlink) {
    try {
      var rawProbe = await baiduProbeDlink(dlnaRes.rawDlink, cookie, bdclnd);
      probe.detail += "；原始形态：" + rawProbe.detail;
      if (rawProbe.best) { probe = rawProbe; }
    } catch (e) {}
  }
  var baseUrl = /^https?:\/\//.test(smdlStr(probe.url)) ? probe.url : dlink;
  var chosenHeaders = probe.chosen.headers || {};
  var hasHeaders = Object.keys(chosenHeaders).length > 0;
  var mainHeaders = {};
  Object.keys(chosenHeaders).forEach(function (k) { mainHeaders[k] = chosenHeaders[k]; });
  if (hasHeaders) mainHeaders["X-Forward-Skip-Redirect-Probe"] = "1";
  var mainUrl = panFileFragmentUrl(baseUrl, payload.name, "");
  var noProbeUrl = panFileFragmentUrl(baseUrl, payload.name, "smdl-no-probe");
  var desc = "v1.3.70；" + dlnaDiag + "；" + probe.note + "；探活明细：" + probe.detail;
  var main = {
    name: "百度原画" + probe.tag,
    url: mainUrl,
    videoURL: mainUrl,
    playerType: "app",
    description: desc,
  };
  if (hasHeaders) main.customHeaders = mainHeaders;
  var noProbe = {
    name: "百度原画·无探测跳过" + probe.tag,
    url: noProbeUrl,
    videoURL: noProbeUrl,
    playerType: "app",
    description: desc,
  };
  if (hasHeaders) {
    var npHeaders = {};
    Object.keys(chosenHeaders).forEach(function (k) { npHeaders[k] = chosenHeaders[k]; });
    noProbe.customHeaders = npHeaders;
  }
  /* 裸链诊断线：只 {name,url,videoURL}，无 customHeaders/playerType，
     永远原始 dlink；与主线同 URL 时加 fragment 防 Rex 去重 */
  var bareUrl = panFileFragmentUrl(dlink, payload.name,
    baseUrl === dlink ? "smdl-bare" : "");
  var lines = [
    main,
    {
      name: "百度原画·裸链·探活" + probe.bare.status + "（裸）",
      url: bareUrl,
      videoURL: bareUrl,
    },
    noProbe,
  ];
  /* 小文件诊断线：同分享最小视频文件同路取链，用主线选定形态
     探活一次，失败静默跳过 */
  if (false && payload.smallFsid && smdlStr(payload.smallFsid) !== smdlStr(payload.fsid)) {
    try {
      var smallPayload = {};
      Object.keys(payload).forEach(function (k) { smallPayload[k] = payload[k]; });
      smallPayload.fsid = payload.smallFsid;
      var smallDlink = (await baiduDlnaDlink(cookie, smallPayload, bdclnd)).dlink;
      var smallProbe = await baiduProbeOne(smallDlink, probe.chosen);
      var smallBase = smallProbe.success ? smallProbe.finalUrl : smallDlink;
      var smallUrl = panFileFragmentUrl(smallBase, payload.smallName, "");
      var small = {
        name: "百度原画·小文件·探活" + smallProbe.status +
          "（" + smallProbe.label + "）",
        url: smallUrl,
        videoURL: smallUrl,
        playerType: "app",
        description: "小文件诊断" + (payload.smallName ? "：" + payload.smallName : "") +
          (payload.smallSize ? "（" + Math.round(payload.smallSize / 1048576) + "MB）" : "") +
          "；探活" + smallProbe.label + "=" + smallProbe.trail.join("→") +
          "@" + (smallProbe.followed ? "最终地址" : "原始dlink"),
      };
      if (hasHeaders) {
        var smallHeaders = {};
        Object.keys(chosenHeaders).forEach(function (k) {
          smallHeaders[k] = chosenHeaders[k];
        });
        smallHeaders["X-Forward-Skip-Redirect-Probe"] = "1";
        small.customHeaders = smallHeaders;
      }
      lines.push(small);
    } catch (e) {}
  }
  return lines;
}
async function baiduTransferMediaLines(cookie, share, payload, bdclnd) {
  if (!bdclnd) bdclnd = await baiduRandsk(cookie, share);
  var transferBody =
    "from=" + encodeURIComponent(payload.uk) +
    "&shareid=" + encodeURIComponent(payload.shareid) +
    "&ondup=newcopy&path=%2F&fsidlist=" + encodeURIComponent("[" + payload.fsid + "]");
  var savedPath = "";
  var transferTries = smdlHasTimer() ? 10 : 15;
  for (var i = 0; i < transferTries && !savedPath; i++) {
    var tresp = await Widget.http.post("https://pan.baidu.com/share/transfer", transferBody, {
      headers: {
        "User-Agent": "Android",
        Referer: "https://pan.baidu.com",
        Cookie: baiduCookieWithBdclnd(cookie, bdclnd),
        "Content-Type": "application/x-www-form-urlencoded",
      },
    });
    var tdata = smdlParseData(tresp) || {};
    if (tdata.errno === 0 && tdata.extra && tdata.extra.list && tdata.extra.list[0]) {
      savedPath = tdata.extra.list[0].to || "";
    } else {
      await smdlDelay(1000);
    }
  }
  if (!savedPath) throw new Error("百度转存失败（空间不足或 Cookie 过期）");
  var lines = await baiduMediainfoLines(cookie, savedPath, bdclnd)
    .catch(function () { return []; });
  if (!lines.length) throw new Error("百度转存成功但未取到转码播放线");
  return lines;
}
function baiduShortDiag(diag) {
  var m = /DLNA errno=(-?\d+)([^；\n（]*)/.exec(smdlStr(diag));
  return m ? ("DLNA errno=" + m[1] + (smdlStr(m[2]).trim() ? " " + smdlStr(m[2]).trim().slice(0, 30) : ""))
    : smdlStr(diag).slice(0, 40);
}
async function baiduPlay(settings, payload) {
  var cookie = panCookieFor(settings, "baidu");
  if (!cookie) throw new Error("请先在模块全局参数里填百度 Cookie");
  smdlBaiduStage = "verify";
  var share = { surl: payload.surl, shorturl: payload.surl && payload.surl.charAt(0) === "1" ? payload.surl.slice(1) : payload.surl, pwd: payload.pwd || "", url: "https://pan.baidu.com/s/" + payload.surl };
  var bdclnd = await baiduRandsk(cookie, share).catch(function () { return ""; });
  if (!bdclnd && payload.seckey) bdclnd = smdlStr(payload.seckey);
  var mode = panTransferMode(settings);
  /* 百度原画顺序（v1.3.22）：只走 DLNA 通道（非 SVIP 可用），
     sharedownload 是 9019 死路已删。DLNA 失败直接回落转存转码
     保底；从不转存只 DLNA。拿到原画给两条对比线，不转存。 */
  var original = null;
  var originalErrors = [];
  try {
    original = await baiduDlnaOriginal(cookie, share, payload, bdclnd);
  } catch (e) {
    originalErrors.push(e);
  }
  if (original) return original;
  var originalDiag = originalErrors.map(function (e) {
    return smdlStr(e && e.message);
  }).join("；");
  if (mode === "neverTransfer") {
    throw new Error("百度原画失败 " + baiduShortDiag(originalDiag) +
      "（从不转存模式）\n" + originalDiag +
      "\n想播就把全局参数「转存模式」改成不转存优先或允许转存兜底");
  }
  /* 原画两条路都失败才回落转存 + mediainfo 转码线 */
  var mediaLines = null;
  var transferError = null;
  try {
    mediaLines = await baiduTransferMediaLines(cookie, share, payload, bdclnd);
  } catch (e) {
    transferError = e;
  }
  /* 诊断可见性：回落线名称/描述带 DLNA 失败原因
     （errno），用户截图即可定位，不带 cookie/sekey/sign 值 */
  var diag = originalDiag.slice(0, 600);
  var withDiag = function (lines) {
    return (lines || []).map(function (r) {
      return {
        name: r.name + "（原画失败 " + baiduShortDiag(diag) + "）",
        description: diag + (r.description ? "\n" + r.description : ""),
        url: r.url,
        customHeaders: r.customHeaders,
        playerType: r.playerType,
      };
    });
  };
  if (mediaLines && mediaLines.length) return withDiag(mediaLines);
  var fallbackStream = await baiduShareStreamingLines(cookie, share, payload, bdclnd)
    .catch(function () { return []; });
  if (fallbackStream.length) return withDiag(fallbackStream);
  throw transferError || originalErrors[originalErrors.length - 1] ||
    new Error("百度未取到播放线");
}
/* ---------------- 115 驱动 ---------------- */

var PAN115_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 115Browser/36.0.0 Chromium/125.0";
var PAN115_VIDEO_EXT = ["mp4", "webm", "avi", "wmv", "flv", "mov", "mkv", "mpeg", "3gp", "ts", "m2ts", "iso", "rmvb", "m4v"];

function pan115ParseShare(link) {
  var m = /https:\/\/(?:115|anxia|115cdn)\.com\/s\/([A-Za-z0-9]+)(?:\?(?:password|pwd)=([A-Za-z0-9]+))?/.exec(link.url);
  if (!m) return null;
  return { shareCode: m[1], receiveCode: m[2] || link.pwd || "" };
}

async function pan115ShareFiles(cookie, link) {
  var share = pan115ParseShare(link);
  if (!share) throw new Error("115 分享链接无法识别");
  var files = [];
  var seenDir = {};
  async function walk(cid, folder) {
    if (seenDir[String(cid)]) return;
    seenDir[String(cid)] = 1;
    var dirs = [];
    var offset = 0;
    for (;;) {
      var url = "https://webapi.115.com/share/snap?share_code=" + share.shareCode +
        "&receive_code=" + encodeURIComponent(share.receiveCode) +
        "&cid=" + cid + "&limit=100&offset=" + offset;
      var resp = await Widget.http.get(url, {
        headers: { "User-Agent": PAN115_UA, Cookie: cookie, Referer: "https://115.com/" },
      });
      var data = smdlParseData(resp) || {};
      var snap = data.data || {};
      var list = snap.list;
      if (!Array.isArray(list) || !list.length) break;
      list.forEach(function (f) {
        if (Number(f.fc) === 0) dirs.push(f);
        else if (Number(f.fc) === 1) {
          var ext = smdlStr(f.n).split(".").pop().toLowerCase();
          if (PAN115_VIDEO_EXT.indexOf(ext) < 0) return;
          files.push({
            pan: "115",
            name: (folder ? folder + "/" : "") + f.n,
            shareCode: share.shareCode,
            receiveCode: share.receiveCode,
            fileId: f.fid,
          });
        }
      });
      offset += list.length;
      if (snap.count && offset >= Number(snap.count)) break;
      if (list.length < 100) break;
    }
    for (var i = 0; i < dirs.length; i++) {
      await walk(dirs[i].cid, folder ? folder + "/" + dirs[i].n : dirs[i].n);
    }
  }
  await walk("", "");
  return files;
}

/* 115 downurl 的 RSA + XOR 编解码（算法常量与上游一致，代码重写） */
var PAN115_KEY_TABLE = [240,229,105,174,191,220,191,138,26,69,232,190,125,166,115,184,222,143,231,196,69,218,134,196,155,100,139,20,106,180,241,170,56,1,53,158,38,105,44,134,0,107,79,165,54,52,98,166,42,150,104,24,242,74,253,189,107,151,143,77,143,137,19,183,108,142,147,237,14,13,72,62,215,47,136,216,254,254,126,134,80,149,79,209,235,131,38,52,219,102,123,156,126,157,122,129,50,234,182,51,222,58,169,89,52,102,59,170,186,129,96,72,185,213,129,156,248,108,132,119,255,84,120,38,95,190,232,30,54,159,52,128,92,69,44,155,118,213,27,143,204,195,184,245];
var PAN115_RSA_N =
  0x8686980c0f5a24c4b9d43020cd2c22703ff3f450756529058b1cf88f09b8602136477198a6e2683149659bd122c33592fdb5ad47944ad1ea4d36c6b172aad6338c3bb6ac6227502d010993ac967d1aef00f0c8e038de2e4d3bc2ec368af2e9f10a6f1eda4f7262f136420c07c331b871bf139f74f3010e3c4fe57df3afb71683n;
var PAN115_RSA_E = 0x10001n;
var PAN115_XOR_A = [141, 165, 165, 141];
var PAN115_XOR_B = [120, 6, 173, 76, 51, 134, 93, 24, 76, 1, 63, 70];

/* 与上游一致的异或对齐：先处理 length&3 的余数段，其余按 key 长度分块 */
function pan115Xor(bytes, key) {
  var out = new Uint8Array(bytes.length);
  var head = bytes.length & 3;
  for (var i = 0; i < bytes.length; i++) {
    var k = i < head ? i : (i - head) % key.length;
    out[i] = bytes[i] ^ key[k];
  }
  return out;
}
function pan115BytesToBig(bytes) {
  var v = 0n;
  for (var i = 0; i < bytes.length; i++) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}
function pan115BigToBytes(v, len) {
  var out = new Uint8Array(len);
  for (var i = len - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}
function pan115ModPow(base, exp, mod) {
  var result = 1n;
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}
function pan115B64Encode(bytes) {
  var chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  var out = "";
  for (var i = 0; i < bytes.length; i += 3) {
    var a = bytes[i];
    var b = i + 1 < bytes.length ? bytes[i + 1] : 0;
    var c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += chars[a >> 2] + chars[((a & 3) << 4) | (b >> 4)];
    out += i + 1 < bytes.length ? chars[((b & 15) << 2) | (c >> 6)] : "=";
    out += i + 2 < bytes.length ? chars[c & 63] : "=";
  }
  return out;
}
function pan115B64Decode(text) {
  var chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  var clean = smdlStr(text).replace(/[^A-Za-z0-9+/=]/g, "");
  var out = [];
  for (var i = 0; i < clean.length; i += 4) {
    var a = chars.indexOf(clean[i]);
    var b = chars.indexOf(clean[i + 1]);
    var c = clean[i + 2] === "=" ? -1 : chars.indexOf(clean[i + 2]);
    var d = clean[i + 3] === "=" ? -1 : chars.indexOf(clean[i + 3]);
    out.push(((a << 2) | (b >> 4)) & 0xff);
    if (c >= 0) out.push((((b & 15) << 4) | (c >> 2)) & 0xff);
    if (d >= 0) out.push((((c & 3) << 6) | d) & 0xff);
  }
  return new Uint8Array(out);
}
function pan115EncodeData(jsonText) {
  var plain = new Uint8Array(smdlUtf8Bytes(jsonText));
  var padded = new Uint8Array(16 + plain.length);
  var xored = pan115Xor(pan115Xor(plain, PAN115_XOR_A).slice().reverse(), PAN115_XOR_B);
  padded.set(xored, 16);
  var out = new Uint8Array(Math.ceil(padded.length / 117) * 128);
  for (var i = 0, n = 0; i < padded.length; i += 117, n += 128) {
    var chunk = padded.subarray(i, Math.min(i + 117, padded.length));
    var block = new Uint8Array(128);
    block[0] = 0;
    block.fill(2, 1, 127 - chunk.length);
    block.set(chunk, 128 - chunk.length);
    var enc = pan115ModPow(pan115BytesToBig(block), PAN115_RSA_E, PAN115_RSA_N);
    out.set(pan115BigToBytes(enc, 128), n);
  }
  return pan115B64Encode(out);
}
function pan115DecodeData(b64) {
  var cipher = pan115B64Decode(b64);
  var plain = [];
  for (var i = 0; i < cipher.length; i += 128) {
    var chunk = cipher.subarray(i, Math.min(i + 128, cipher.length));
    var dec = pan115BigToBytes(
      pan115ModPow(pan115BytesToBig(chunk), PAN115_RSA_E, PAN115_RSA_N), 128
    );
    var start = dec.indexOf(0, 1);
    for (var j = start + 1; j < dec.length; j++) plain.push(dec[j]);
  }
  var bytes = new Uint8Array(plain);
  var key = new Uint8Array(12);
  var n = 12 * 11;
  for (var k = 0; k < 12; k++) {
    var s = bytes[k] + PAN115_KEY_TABLE[k * 12];
    key[k] = PAN115_KEY_TABLE[n] ^ (s & 0xff);
    n -= 12;
  }
  var body = pan115Xor(bytes.subarray(16), key).slice().reverse();
  var decoded = pan115Xor(body, PAN115_XOR_A);
  var text = "";
  for (var t = 0; t < decoded.length; t++) text += String.fromCharCode(decoded[t]);
  return decodeURIComponent(escape(text));
}

async function pan115Play(settings, payload) {
  var cookie = panCookieFor(settings, "115");
  if (!cookie) throw new Error("请先在模块全局参数里填 115 Cookie");
  var body = "data=" + encodeURIComponent(pan115EncodeData(JSON.stringify({
    share_code: payload.shareCode,
    receive_code: payload.receiveCode || "",
    file_id: String(payload.fileId),
  })));
  var resp = await Widget.http.post("https://pro.api.115.com/app/share/downurl", body, {
    headers: {
      "User-Agent": PAN115_UA,
      Referer: "https://115.com/",
      Origin: "https://115.com",
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: cookie,
    },
  });
  var data = smdlParseData(resp) || {};
  if (data.error && /登录/.test(data.error)) throw new Error("115 Cookie 已过期，请重新填");
  if (!data.data) throw new Error("115 未返回直链：" + smdlStr(data.error || data.state));
  var parsed = JSON.parse(pan115DecodeData(data.data));
  var url = parsed && parsed.url && parsed.url.url;
  if (!url) throw new Error("115 直链解析失败");
  return [{ name: "115原画", url: url, customHeaders: panPlayHeaders("115", cookie), playerType: "app" }];
}

/* ---------------- 网盘站详情组装 ---------------- */

async function panShareFiles(settings, link) {
  var cookie = panCookieFor(settings, link.pan);
  if (link.pan === "quark") return quarkShareFiles(cookie, link);
  if (link.pan === "baidu") return baiduShareFiles(cookie, link);
  if (link.pan === "115") return pan115ShareFiles(cookie, link);
  return [];
}

async function panSiteDetail(settings, siteKey, vodId) {
  var siteName = siteKey === "muou" ? "木偶" : "玩偶";
  var path = siteKey === "muou"
    ? (/^\//.test(vodId) ? vodId : "/index.php/vod/detail/id/" + vodId + ".html")
    : "/index.php/voddetail/" + vodId + ".html";
  var r = await panSiteFetch(siteKey, siteKey === "muou" ? MUOU_BASES : WOGG_BASES, path);
  var html = r.html;
  var titleM = /class="page-title"[^>]*>([^<]+)/.exec(html) ||
    /<title>([^<]+)<\/title>/.exec(html);
  var title = titleM ? smdlStripTags(titleM[1]).replace(/[-_].*$/, "").trim() : siteName + "详情";
  var picM = /class="[^"]*lazyload[^"]*"[^>]*(?:data-src|src)="([^"]+)"/.exec(html) ||
    /property="og:image" content="([^"]+)"/.exec(html);
  var pic = panSiteAbsUrl(r.base, picM ? picM[1] : "");
  var descM = /class="video-info-content"[^>]*>([\s\S]*?)<\/div>/.exec(html) ||
    /剧情[：:]?\s*<\/[^>]+>\s*<[^>]+>([\s\S]*?)<\//.exec(html);
  var description = descM ? smdlStripTags(descM[1]) : "";
  var links = panParseLinks(html);
  return panLinksDetail(settings, {
    id: siteKey + "-" + vodId,
    title: title,
    pic: pic,
    description: description,
    genreTitle: siteName + " [网盘]",
    link: "smdl://" + siteKey + "/" + encodeURIComponent(vodId),
  }, links);
}

/* 网盘链接 -> 分集（木偶/玩偶/TG 共用）：没填 Cookie 给提示，填了列文件 */
async function panLinksDetail(settings, meta, links) {
  var episodes = [];
  var notes = [];
  if (!links.length) notes.push("没提取到网盘链接（页面结构可能变了）");
  for (var i = 0; i < links.length; i++) {
    var link = links[i];
    if (["quark", "baidu", "115"].indexOf(link.pan) < 0) {
      episodes.push({
        name: link.name + "：暂不支持播放",
        link: "smdl://pan-notice/" + link.pan + "?msg=" +
          encodeURIComponent(link.name + "链接暂不支持播放：" + link.url),
      });
      notes.push(link.name + "链接暂不支持播放：" + link.url);
      continue;
    }
    if (!panCookieFor(settings, link.pan)) {
      episodes.push({
        name: link.name + "：请先填 Cookie",
        link: "smdl://pan-notice/" + link.pan,
      });
      notes.push("在模块全局参数里填" + link.name + " Cookie 后重新打开详情，就能列出分集播放。");
      continue;
    }
    try {
      var files = await panShareFiles(settings, link);
      if (!files.length) {
        notes.push(link.name + "分享里没找到视频文件");
        continue;
      }
      files.forEach(function (f, idx) {
        baiduAttachSmallFile(files, f);
        episodes.push({
          name: link.name + "·" + panEpisodeName(f.name, idx),
          link: panPlayLink(f),
        });
      });
    } catch (e) {
      notes.push(link.name + "列文件失败：" + e.message);
      episodes.push({
        name: link.name + "：列文件失败，点看原因",
        link: "smdl://pan-notice/" + link.pan + "?msg=" + encodeURIComponent(e.message),
      });
    }
  }
  return {
    id: meta.id,
    type: "url",
    title: meta.title,
    coverUrl: meta.pic || "",
    posterPath: meta.pic || "",
    genreTitle: meta.genreTitle,
    description: [meta.description].concat(notes).filter(Boolean).join("\n"),
    mediaType: episodes.length > 1 ? "tv" : "movie",
    link: meta.link,
    episodeItems: smdlEpisodeItems(episodes, meta.id),
  };
}

async function panPlay(settings, payload) {
  if (payload.pan === "quark") return quarkPlay(settings, payload);
  if (payload.pan === "baidu") return baiduPlay(settings, payload);
  if (payload.pan === "115") return pan115Play(settings, payload);
  throw new Error("不支持的网盘类型：" + smdlStr(payload.pan));
}



/* ---------------- TG搜 / TG频道 ----------------
   tg搜：优先 tgsou 聚合搜索服务器（默认用户提供的
   https://tgsou.lmentor.dpdns.org，可在全局参数「TG搜服务器地址」改；
   接口为根路径 ?channelUsername=频道,频道&pic=true&keyword=词，
   返回 {results:[字符串]}，格式同 SMDL tgsou 配置思路），
   服务器 8 秒超时/失败/无结果时直连 t.me/s/<频道>?q=关键词 兜底，
   不卡死在死服务上。预置频道为用户提供的 8 个百度/UC/123 网盘频道，
   用户参数里填的频道优先。
   tg频道：直连 t.me/s/<频道> 公开预览页解析消息里的网盘链接。
   播放复用夸克/百度/115 驱动，UC/123 链接只列出提示暂不支持。
   未真机验证：该服务器与 t.me 在 Rex 网络下能否打开，要实测。 */

var TG_CHANNELS = [
  "baidyunpan", "bdwpzhpd", "Baidu_Netdisk", "yunpanuc",
  "yun123pan", "yp123pan", "ucquark", "Panzi88com",
];
var TGSOU_SERVICE = "https://tgsou.lmentor.dpdns.org/";

/* TG搜服务器地址：参数留空用默认，填了用填的（自动补协议/尾斜杠） */
function tgsouServerBase(settings) {
  return smdlNormalizeBase(settings && settings.tgsouServer, TGSOU_SERVICE.replace(/\/+$/, "")) + "/";
}

/* Rex JS 环境没有 setTimeout（真机报错 Can't find variable: setTimeout，
   2026-12-18 哪吒详情页实测），ForwardWidget 官方文档里 Widget.http
   选项也只有 allow_redirects/headers/params/zlibMode，没有 timeout 参数。
   所以所有定时器用法都必须先做存在性守卫：有定时器才超时/延时，
   没有就降级为无超时（靠并行+TG优先+不等待慢站，见详情聚合）。 */
function smdlHasTimer() {
  return typeof setTimeout === "function";
}

/* 延时：无定时器时立即返回，轮询靠请求本身的往返耗时+有限重试次数 */
function smdlDelay(ms) {
  if (!smdlHasTimer()) return Promise.resolve();
  return new Promise(function (r) { setTimeout(r, ms); });
}

/* 给请求加超时：有定时器才生效；无定时器原样返回，不报错不挂起 */
function smdlWithTimeout(promise, ms, label) {
  if (!smdlHasTimer()) return promise;
  var timer = null;
  var timeout = new Promise(function (_, reject) {
    timer = setTimeout(function () { reject(new Error(label + "超时")); }, ms);
  });
  return Promise.race([promise, timeout]).then(
    function (v) { if (typeof clearTimeout === "function") clearTimeout(timer); return v; },
    function (e) { if (typeof clearTimeout === "function") clearTimeout(timer); throw e; }
  );
}

/* 让出几轮微任务：等已经快速返回的并行任务把完成标记打上 */

/* v1.3.42 真等待：Rex 无 setTimeout，smdlYieldTurns 只是微任务
   不耗真实时间，木偶/玩偶还没返回就被丢掉。用 TG搜接口往返
   当延时轮询，等 states 全部 done 或轮数用完。 */
async function smdlWaitStates(states, maxRounds) {
  for (var r = 0; r < (maxRounds || 30); r++) {
    if (states.every(function (st) { return st.done; })) return r;
    try {
      await Widget.http.get("https://www.baidu.com/favicon.ico?wait=" + r + "x" + states.length, { headers: {} });
    } catch (e) {}
  }
  return maxRounds || 30;
}
async function smdlYieldTurns(n) {
  for (var i = 0; i < (n || 10); i++) await Promise.resolve();
}

/* 清洗用户填的 TG 频道：去掉 @、t.me 链接前缀、空白和重复，
   只留合法频道用户名（字母/数字/下划线） */
function tgParseChannelsInput(raw) {
  var out = [];
  var seen = {};
  smdlStr(raw).split(/[\s,，;；、|]+/).forEach(function (part) {
    var ch = part.trim()
      .replace(/^https?:\/\/(?:t\.me|telegram\.me)\//i, "")
      .replace(/^(?:t\.me|telegram\.me)\//i, "")
      .replace(/^@+/, "")
      .split(/[/?#]/)[0]
      .trim();
    if (!/^[A-Za-z0-9_]{3,64}$/.test(ch)) return;
    var key = ch.toLowerCase();
    if (seen[key]) return;
    seen[key] = 1;
    out.push(ch);
  });
  return out;
}

function tgUserChannels(settings) {
  return tgParseChannelsInput(settings && settings.tgChannels);
}

/* 用户填了用用户的，没填用预置 */
function tgEffectiveChannels(settings) {
  var user = tgUserChannels(settings);
  return user.length ? user : TG_CHANNELS.slice();
}

function tgItem(payload, genreTitle) {
  return {
    id: payload.id,
    type: "url",
    title: payload.title,
    coverUrl: payload.pic || "",
    posterPath: payload.pic || "",
    genreTitle: genreTitle,
    description: payload.description || "",
    link: "smdl://tg/" + encodeURIComponent(JSON.stringify(payload)),
  };
}

async function tgFetchHtml(url) {
  var resp = await Widget.http.get(url, {
    headers: { "User-Agent": SMDL_UA, "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8" },
  });
  var html = smdlStr(smdlParseData(resp));
  if (!html || (html.indexOf("tgme_widget_message") < 0 && html.indexOf("tgme_channel_info") < 0)) {
    throw new Error("TG 页面无内容（频道不存在或 t.me 打不开）");
  }
  return html;
}

/* 解析 t.me/s 频道页：只保留带网盘链接的消息 */
function tgParseMessages(html, channel, genreTitle) {
  var items = [];
  var seen = {};
  var chunks = smdlStr(html).split(/tgme_widget_message(?=[\s"])/);
  for (var i = 1; i < chunks.length; i++) {
    var chunk = chunks[i].slice(0, 12000);
    var postM = /data-post="([^"]+)"/.exec(chunk);
    var postId = postM ? postM[1].split("/").pop() : String(i);
    var links = panParseLinks(chunk.replace(/&amp;/g, "&"));
    if (!links.length) continue;
    var textM = /tgme_widget_message_text[^>]*>([\s\S]*?)<\/div>/.exec(chunk);
    var text = textM
      ? textM[1].split(/<br\s*\/?>/i).map(function (line) { return smdlStripTags(line); }).filter(Boolean).join("\n")
      : "";
    var title = (text.split("\n").filter(Boolean)[0] || ("TG 资源 " + postId)).slice(0, 80);
    var picM = /background-image:url\(['"]([^'"]+)['"]\)/.exec(chunk);
    var key = channel + "/" + postId;
    if (seen[key]) continue;
    seen[key] = 1;
    items.push(tgItem({
      id: "tg-" + channel + "-" + postId,
      title: title,
      pic: picM ? picM[1] : "",
      description: text.slice(0, 500),
      links: links,
    }, genreTitle));
  }
  return items;
}

function tgMinPostId(html) {
  var ids = [];
  var re = /data-post="[^"/]+\/(\d+)"/g;
  var m;
  while ((m = re.exec(html))) ids.push(parseInt(m[1], 10));
  return ids.length ? Math.min.apply(null, ids) : 0;
}

async function tgChannelList(channel, page, genreTitle) {
  var ch = smdlStr(channel).trim() || TG_CHANNELS[0];
  var html = await tgFetchHtml("https://t.me/s/" + encodeURIComponent(ch));
  var p = Math.max(1, page || 1);
  while (p > 1) {
    var before = tgMinPostId(html);
    if (!before) break;
    html = await tgFetchHtml(
      "https://t.me/s/" + encodeURIComponent(ch) + "?before=" + before
    );
    p--;
  }
  return tgParseMessages(html, ch, genreTitle || "TG频道 [网盘]");
}

/* 「我的频道」：合并拉用户填的频道（最多 10 个）最新资源；
   没填则合并预置的 8 个频道 */
async function tgCustomChannelList(settings, page) {
  var user = tgUserChannels(settings).slice(0, 10);
  if (!user.length) user = TG_CHANNELS.slice();
  var jobs = user.map(function (ch) {
    return tgChannelList(ch, page, "TG频道 · " + ch)
      .catch(function (e) { return { __tgError: e }; });
  });
  var results = await Promise.all(jobs);
  var merged = [];
  var seen = {};
  var firstError = null;
  results.forEach(function (list) {
    if (list && list.__tgError) {
      if (!firstError) firstError = list.__tgError;
      return;
    }
    (list || []).forEach(function (it) {
      if (it && it.link && !seen[it.link]) {
        seen[it.link] = 1;
        merged.push(it);
      }
    });
  });
  if (!merged.length && firstError) throw firstError;
  return merged;
}

async function tgDirectSearch(keyword, genreTitle, settings) {
  var user = tgUserChannels(settings);
  var channels = user.length ? user.slice(0, 10) : TG_CHANNELS.slice();
  var jobs = channels.map(function (ch) {
    return tgFetchHtml(
      "https://t.me/s/" + encodeURIComponent(ch) + "?q=" + encodeURIComponent(keyword)
    ).then(function (html) {
      return tgParseMessages(html, ch, genreTitle);
    }).catch(function () { return []; });
  });
  var results = await Promise.all(jobs);
  var merged = [];
  var seen = {};
  results.forEach(function (list) {
    list.forEach(function (it) {
      var key = it.title;
      if (!seen[key]) { seen[key] = 1; merged.push(it); }
    });
  });
  return merged;
}

/* tgsou 服务器返回 {results:["...$$$id@pic$$name##id@pic$$name", ...]}；
   也兼容 results 里是对象 {title/name, url/link, pic/cover} 的格式 */
function tgsouParseResults(data) {
  var items = [];
  var results = [];
  if (Array.isArray(data)) results = data;
  else if (data && Array.isArray(data.results)) results = data.results;
  else if (data && data.data && Array.isArray(data.data.results)) results = data.data.results;
  results.forEach(function (entry) {
    if (entry && typeof entry === "object") {
      var title = smdlStripTags(entry.title || entry.name || "TG 资源");
      var links0 = panParseLinks(
        [entry.url, entry.link, entry.id, entry.text, entry.description, title]
          .map(smdlStr).join(" ")
      );
      if (!links0.length) return;
      var pic0 = smdlStr(entry.pic || entry.cover || entry.coverUrl || entry.posterPath);
      items.push(tgItem({
        id: "tgsou-" + items.length + "-" + links0[0].url.split("/").pop(),
        title: title.slice(0, 80),
        pic: /^https?:\/\//.test(pic0) ? pic0 : "",
        description: smdlStr(entry.description || entry.text).slice(0, 500),
        links: links0,
      }, "TG搜 [网盘]"));
      return;
    }
    var parts = smdlStr(entry).split("$$$");
    if (parts.length < 2 || !parts[1]) return;
    parts[1].split("##").forEach(function (seg) {
      var at = seg.indexOf("@");
      if (at < 0) return;
      var id = seg.slice(0, at);
      var rest = seg.slice(at + 1).split("$$");
      var pic = rest[0] || "";
      var name = smdlStripTags(rest.slice(1).join("$$") || "TG 资源");
      var links = panParseLinks(id + " " + name);
      if (!links.length) return;
      items.push(tgItem({
        id: "tgsou-" + items.length + "-" + links[0].url.split("/").pop(),
        title: name.slice(0, 80),
        pic: /^https?:\/\//.test(pic) ? pic : "",
        description: "",
        links: links,
      }, "TG搜 [网盘]"));
    });
  });
  return items;
}

/* TG搜：服务器优先（聚合多频道），失败/无结果直连频道兜底。
   频道用用户参数里填的，没填用预置 8 个。
   有定时器：服务器 8 秒超时后走直连。无定时器（Rex 真机）：没法超时，
   改服务器与直连并行竞速，先出结果的赢，服务器挂起也不会挡住兜底。 */
async function tgsouSearch(keyword, settings) {
  var url = tgsouServerBase(settings) +
    "?channelUsername=" + tgEffectiveChannels(settings).join(",") +
    "&pic=true&keyword=" + encodeURIComponent(keyword);
  var serverJob = smdlWithTimeout(
    Widget.http.get(url, { headers: { "User-Agent": SMDL_UA } }),
    8000, "TG搜服务器"
  ).then(function (resp) {
    var items = tgsouParseResults(smdlParseData(resp));
    if (!items.length) throw new Error("TG搜服务器无结果");
    return items;
  });
  if (!smdlHasTimer()) {
    var directJob = tgDirectSearch(keyword, "TG搜 [网盘]", settings).then(function (items) {
      if (!items.length) throw new Error("t.me 直连无结果");
      return items;
    });
    var errors = [];
    var winner = await new Promise(function (resolve) {
      var pending = 2;
      [serverJob, directJob].forEach(function (job) {
        job.then(
          function (items) { resolve(items); },
          function (e) {
            errors.push(smdlStr(e && e.message).slice(0, 40));
            if (--pending === 0) resolve(null);
          }
        );
      });
    });
    if (winner) return winner;
    throw new Error(
      "TG搜没搜到：" + errors.join("；") +
      "（可能服务器/t.me 在当前网络打不开）"
    );
  }
  var serverError = null;
  try {
    return await serverJob;
  } catch (e) {
    serverError = e;
  }
  var direct = await tgDirectSearch(keyword, "TG搜 [网盘]", settings);
  if (direct.length) return direct;
  throw new Error(
    "TG搜没搜到：服务器" + (serverError ? "（" + smdlStr(serverError.message).slice(0, 40) + "）" : "") +
    "且 t.me 直连无结果（可能服务器/t.me 在当前网络打不开）"
  );
}

async function tgDetail(settings, payload) {
  return panLinksDetail(settings, {
    id: payload.id || "tg-detail",
    title: payload.title || "TG 资源",
    pic: payload.pic || "",
    description: payload.description || "",
    genreTitle: "TG [网盘]",
    link: "smdl://tg/" + encodeURIComponent(JSON.stringify(payload)),
  }, payload.links || []);
}

/* ---------------- Rex 入口函数 ---------------- */

async function loadDefaultList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var settings = smdlSettings(params);
  var page = Math.max(1, parseInt(params.page, 10) || 1);
  if (settings.defaultSite === "jinpai") return jinpaiList("home", page);
  if (settings.defaultSite === "rebo") return reboList(page);
  if (settings.defaultSite === "dongpiandi") return dongpiandiList("", page);
  if (settings.defaultSite === "douban") return doubanList("movie", page);
  if (settings.defaultSite === "cms") return cmsList(settings, "", page);
  if (settings.defaultSite === "muou") return muouList("1", page);
  if (settings.defaultSite === "wogg") return woggList("1", page);
  if (settings.defaultSite === "tgsou") return tgsouSearch("电影", settings);
  if (settings.defaultSite === "tgchannel") return tgCustomChannelList(settings, page);
  return ikanbotList(settings, "movie", page);
}

async function loadIkanbotList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var settings = smdlSettings(params);
  var page = Math.max(1, parseInt(params.page, 10) || 1);
  return ikanbotList(settings, smdlStr(params.category) || "movie", page);
}

async function loadJinpaiList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var page = Math.max(1, parseInt(params.page, 10) || 1);
  return jinpaiList(smdlStr(params.category) || "home", page);
}

async function loadCmsList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var settings = smdlSettings(params);
  var page = Math.max(1, parseInt(params.page, 10) || 1);
  return cmsList(settings, smdlStr(params.category), page);
}

async function loadReboList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var page = Math.max(1, parseInt(params.page, 10) || 1);
  return reboList(page);
}

async function loadDongpiandiList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var page = Math.max(1, parseInt(params.page, 10) || 1);
  return dongpiandiList(smdlStr(params.category), page);
}

async function loadDoubanList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var page = Math.max(1, parseInt(params.page, 10) || 1);
  return doubanList(smdlStr(params.category) || "movie", page);
}

async function loadMuouList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var page = Math.max(1, parseInt(params.page, 10) || 1);
  return muouList(smdlStr(params.category) || "1", page);
}

async function loadWoggList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var page = Math.max(1, parseInt(params.page, 10) || 1);
  return woggList(smdlStr(params.category) || "1", page);
}

async function loadTgsouList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var settings = smdlSettings(params);
  return tgsouSearch(smdlStr(params.category) || "电影", settings);
}

async function loadTgChannelList(params) {
  params = params || {};
  smdlSaveSettings(params);
  var settings = smdlSettings(params);
  var page = Math.max(1, parseInt(params.page, 10) || 1);
  var category = smdlStr(params.category);
  if (!category || category === "__custom__") {
    return tgCustomChannelList(settings, page);
  }
  return tgChannelList(category, page);
}

function smdlSearchErrorItem(siteName, e) {
  return {
    id: "smdl-error-" + siteName,
    type: "url",
    title: siteName + "搜索失败：" + smdlStr(e && e.message).slice(0, 60),
    coverUrl: "", posterPath: "",
    genreTitle: siteName + " [网盘]",
    description: smdlStr(e && e.message),
    link: "smdl://error/" + encodeURIComponent(siteName),
  };
}

async function search(params) {
  params = params || {};
  smdlSaveSettings(params);
  var settings = smdlSettings(params);
  var keyword = smdlStr(params.keyword || params.query).trim();
  if (!keyword) return [];
  try {
    if (typeof Widget !== "undefined" && Widget.storage && typeof Widget.storage.set === "function") {
      Widget.storage.set("smdl-rex-last-search", JSON.stringify({ keyword: keyword, ts: Date.now() }));
    }
  } catch (e) {}
  if (settings.aggregateSearch !== "enable") {
    if (settings.defaultSite === "jinpai") return jinpaiSearch(keyword);
    if (settings.defaultSite === "rebo") return reboSearch(keyword);
    if (settings.defaultSite === "dongpiandi") return dongpiandiSearch(keyword);
    if (settings.defaultSite === "douban") return doubanSearch(keyword);
    if (settings.defaultSite === "cms") return cmsSearch(settings, keyword);
    if (settings.defaultSite === "muou") return muouSearch(keyword);
    if (settings.defaultSite === "wogg") return woggSearch(keyword);
    if (settings.defaultSite === "tgsou") return tgsouSearch(keyword, settings);
    if (settings.defaultSite === "tgchannel") return tgDirectSearch(keyword, "TG频道 [网盘]", settings);
    return ikanbotSearch(settings, keyword);
  }
  var jobs = [
    ikanbotSearch(settings, keyword).catch(function () { return []; }),
    cmsSearch(settings, keyword).catch(function () { return []; }),
    jinpaiSearch(keyword).catch(function () { return []; }),
    reboSearch(keyword).catch(function () { return []; }),
    dongpiandiSearch(keyword).catch(function () { return []; }),
    doubanSearch(keyword).catch(function () { return []; }),
    muouSearch(keyword).catch(function (e) { return [smdlSearchErrorItem("木偶", e)]; }),
    woggSearch(keyword).catch(function (e) { return [smdlSearchErrorItem("玩偶", e)]; }),
    tgsouSearch(keyword, settings).catch(function (e) { return [smdlSearchErrorItem("TG搜", e)]; }),
  ];
  var results = await Promise.all(jobs);
  var merged = [];
  var seen = {};
  results.forEach(function (list) {
    (list || []).forEach(function (it) {
      if (it && it.link && !seen[it.link]) {
        seen[it.link] = 1;
        merged.push(it);
      }
    });
  });
  return merged;
}

async function loadDetail(link) {
  var settings = smdlSettings(null);
  var raw = smdlStr(link);
  var m;
  if ((m = /^smdl:\/\/ikanbot\/(.+)$/.exec(raw))) {
    return ikanbotDetail(settings, decodeURIComponent(m[1]));
  }
  if ((m = /^smdl:\/\/jinpai\/([^/?#]+)$/.exec(raw))) {
    return jinpaiDetail(settings, decodeURIComponent(m[1]));
  }
  if ((m = /^smdl:\/\/rebo\/([^/?#]+)$/.exec(raw))) {
    return reboDetail(settings, decodeURIComponent(m[1]));
  }
  if ((m = /^smdl:\/\/dongpiandi\/([^/?#]+)$/.exec(raw))) {
    return dongpiandiDetail(settings, decodeURIComponent(m[1]));
  }
  if ((m = /^smdl:\/\/douban\/([^/?#]+)(?:\?title=([^&]+))?$/.exec(raw))) {
    return doubanDetail(decodeURIComponent(m[1]), m[2] ? decodeURIComponent(m[2]) : "");
  }
  if ((m = /^smdl:\/\/(muou|wogg)\/(.+)$/.exec(raw))) {
    return panSiteDetail(settings, m[1], decodeURIComponent(m[2]));
  }
  if ((m = /^smdl:\/\/tg\/(.+)$/.exec(raw))) {
    return tgDetail(settings, JSON.parse(decodeURIComponent(m[1])));
  }
  if ((m = /^smdl:\/\/cms\/([^/?#]+)(?:\?api=([^&]+))?$/.exec(raw))) {
    var linkApi = m[2] ? decodeURIComponent(m[2]) : "";
    return cmsDetail(settings, decodeURIComponent(m[1]), linkApi);
  }
  return null;
}

/* ---------------- 详情页资源聚合（TMDB 上下文） ----------------
   Rex/Forward 详情页会把 tmdbId/type/season/episode（及 title/seriesName
   等片名字段，视客户端而定）传给每个 stream 模块的 loadResource 聚合
   「播放资源」。这里按片名搜木偶/玩偶/TG，网盘分享链接经夸克/百度/115
   驱动解析成最终直链返回（VideoResource 的 url 必须是可播地址）。 */

function smdlLastSearchKeyword() {
  try {
    if (typeof Widget !== "undefined" && Widget.storage && typeof Widget.storage.get === "function") {
      var raw = Widget.storage.get("smdl-rex-last-search");
      var saved = typeof raw === "string" ? JSON.parse(raw) : raw;
      if (saved && saved.keyword && Date.now() - (saved.ts || 0) < 2 * 3600 * 1000) {
        return smdlStr(saved.keyword).trim();
      }
    }
  } catch (e) {}
  return "";
}

function smdlDetailTitle(params) {
  /* ForwardWidget 规范里 loadResource 传参只保证 tmdbId/imdbId/id/type/
     season/episode/link/videoUrl，片名不保证有；尽量多读几个字段，
     再退到最近搜索词，最后由 smdlTmdbTitle 用 tmdbId 查中文片名。 */
  var fields = ["title", "seriesName", "series_name", "mediaTitle", "showName",
    "vodName", "name", "originalTitle", "originalName", "keyword", "query"];
  for (var i = 0; i < fields.length; i++) {
    var v = smdlStr(params[fields[i]]).trim();
    if (v) return v;
  }
  var nested = params.item || params.media || params.detail || {};
  for (var j = 0; j < fields.length; j++) {
    var nv = smdlStr(nested[fields[j]]).trim();
    if (nv) return nv;
  }
  return smdlLastSearchKeyword();
}

/* 没片名时用 tmdbId 查 TMDB 中文页标题（3 秒超时，查不到返回空） */
async function smdlTmdbTitle(params) {
  var rawId = smdlStr(params.tmdbId != null ? params.tmdbId : params.id);
  var idM = /(\d+)\s*$/.exec(rawId);
  if (!idM) return "";
  var type = smdlStr(params.type || params.mediaType).toLowerCase();
  var kind = type === "movie" ? "movie"
    : (type === "tv" || params.season != null || params.seasonNumber != null ? "tv" : "");
  var kinds = kind ? [kind] : ["tv", "movie"];
  for (var i = 0; i < kinds.length; i++) {
    try {
      var resp = await smdlWithTimeout(
        Widget.http.get(
          "https://www.themoviedb.org/" + kinds[i] + "/" + idM[1] + "?language=zh-CN",
          { headers: { "User-Agent": SMDL_UA, "Accept-Language": "zh-CN,zh;q=0.9" } }
        ),
        3000, "TMDB查片名"
      );
      var html = smdlStr(smdlParseData(resp));
      var m = /property="og:title"\s+content="([^"]+)"/.exec(html) ||
        /<title>([^<]+)<\/title>/i.exec(html);
      if (m) {
        var t = smdlStripTags(m[1])
          .replace(/\s*[（(]\d{4}[）)]\s*$/, "")
          .replace(/\s*[—-]\s*The Movie Database.*$/i, "")
          .trim();
        if (t) return t;
      }
    } catch (e) {}
  }
  return "";
}

/* 可见占位资源：Rex 资源聚合会吞掉 stream 模块的报错只显示成功组，
   抛错等于无声消失；返回一条写明原因的资源用户才看得到 SMDL 来过。
   url 用分享链接本身（无分享时用 TG搜服务器地址），不是假直链。 */
function smdlNoticeResource(name, description, url) {
  return {
    name: name.slice(0, 80),
    description: description || "",
    url: url || TGSOU_SERVICE,
  };
}

/* 从条目标题提取季数标签，如「爱情公寓 第二季 4K 全集」→「第二季」 */
function smdlSeasonLabel(text) {
  var m = /第([一二三四五六七八九十\d]+)季/.exec(smdlStr(text));
  if (m) return "第" + m[1] + "季";
  var m2 = /(?:Season\s*|S)(\d{1,2})(?![0-9])/i.exec(smdlStr(text));
  if (m2) return "第" + m2[1] + "季";
  return "";
}

/* 从搜索条目拿网盘分享链接：TG 条目 link 里就带，木偶/玩偶要抓详情页 */
async function smdlItemPanLinks(item) {
  var link = smdlStr(item && item.link);
  var m = /^smdl:\/\/tg\/(.+)$/.exec(link);
  if (m) {
    try { return JSON.parse(decodeURIComponent(m[1])).links || []; } catch (e) { return []; }
  }
  var m2 = /^smdl:\/\/(muou|wogg)\/(.+)$/.exec(link);
  if (m2) {
    var vodId = decodeURIComponent(m2[2]);
    var path = m2[1] === "muou"
      ? (/^\//.test(vodId) ? vodId : "/index.php/vod/detail/id/" + vodId + ".html")
      : "/index.php/voddetail/" + vodId + ".html";
    var r = await panSiteFetch(m2[1], m2[1] === "muou" ? MUOU_BASES : WOGG_BASES, path);
    return panParseLinks(r.html);
  }
  return [];
}

/* 文件形态分（v1.3.23）：普通大小 mp4 优先，先验证带头能播，
   再测 REMUX 大文件排除码率/解码因素。标题或文件名含 mp4、
   WEB-DL/HDTV 加分；REMUX/杜比视界/60fps/BluRay 降权；
   已知大小时 0.3-8GB 适中加分，超大文件降权。 */
function smdlFormatScore(text, size) {
  var t = smdlStr(text);
  var score = 0;
  if (/\.mp4(?![a-z0-9])/i.test(t) || /(?:^|[^a-z0-9])mp4(?:[^a-z0-9]|$)/i.test(t)) score += 25;
  if (/web[- ]?dl|hdtv/i.test(t)) score += 10;
  if (/remux/i.test(t)) score -= 35;
  if (/dolby[ .]?vision|\bDV\b|杜比视界/i.test(t)) score -= 25;
  if (/60\s?fps/i.test(t)) score -= 15;
  if (/blu[- ]?ray|bdrip/i.test(t)) score -= 10;
  var sz = Number(size) || 0;
  if (sz > 0) {
    var gb = sz / (1024 * 1024 * 1024);
    if (gb >= 0.3 && gb <= 8) score += 15;
    else if (gb > 15) score -= 20;
    else if (gb > 8) score -= 8;
  }
  return score;
}
function smdlBestPanFile(files) {
  var best = files[0], bestScore = -Infinity;
  files.forEach(function (f) {
    var sc = smdlFormatScore(f.name, f.size);
    if (sc > bestScore) { bestScore = sc; best = f; }
  });
  return best;
}

/* 按集号挑文件：匹配 E##/第#集/EP## 的里面再按形态分挑普通
   mp4 优先；电影在全部文件里挑形态分最高；匹配不到按集号取 */
function smdlPickPanFile(files, episode) {
  if (!files.length) return null;
  var ep = parseInt(episode, 10) || 0;
  if (ep > 0 && files.length > 1) {
    var pats = [
      new RegExp("[Ee][Pp]?0*" + ep + "(?![0-9])"),
      new RegExp("第0*" + ep + "[集话話]"),
    ];
    for (var p = 0; p < pats.length; p++) {
      var matched = files.filter(function (f) { return pats[p].test(smdlStr(f.name)); });
      if (matched.length) return smdlBestPanFile(matched);
    }
    if (ep <= files.length) return files[ep - 1];
  }
  return smdlBestPanFile(files);
}

/* 候选标题匹配分：与详情片名越接近排越前；纪录片/幕后/花絮类
   降权（详情片名本身含这些词时不降），季数与详情一致加权 */
function smdlCandidateScore(title, itemTitle, season) {
  var t = smdlStr(title).replace(/\s+/g, "");
  var it = smdlStr(itemTitle).replace(/\s+/g, "");
  var score = 0;
  if (t && it.indexOf(t) >= 0) score += 100;
  else if (t) {
    var hit = 0;
    for (var i = 0; i < t.length; i++) if (it.indexOf(t[i]) >= 0) hit++;
    score += Math.round(60 * hit / t.length);
  }
  var extra = ["纪录片", "幕后", "花絮", "特辑", "预告", "访谈", "制作特辑", "删减"];
  extra.forEach(function (w) {
    if (it.indexOf(w) >= 0 && t.indexOf(w) < 0) score -= 80;
  });
  score += smdlFormatScore(itemTitle, 0);
  var seasonLabel = smdlSeasonLabel(itemTitle);
  var want = parseInt(season, 10) || 0;
  if (want > 0 && seasonLabel) {
    var cn = { "一": 1, "二": 2, "三": 3, "四": 4, "五": 5, "六": 6, "七": 7, "八": 8, "九": 9, "十": 10 };
    var m = /第(.+)季/.exec(seasonLabel);
    var got = m ? (cn[m[1]] || parseInt(m[1], 10) || 0) : 0;
    score += got === want ? 30 : -30;
  }
  return score;
}

/* 候选交错：按网盘分组（组内保持排序），轮流取一条，最多 cap 条，
   确保不同网盘都试到、不被同类失败耗满名额 */
function smdlInterleaveCandidates(candidates, cap) {
  var groups = [];
  var byPan = {};
  candidates.forEach(function (c) {
    if (!byPan[c.link.pan]) { byPan[c.link.pan] = []; groups.push(byPan[c.link.pan]); }
    byPan[c.link.pan].push(c);
  });
  var out = [];
  for (var round = 0; out.length < cap; round++) {
    var added = false;
    for (var g = 0; g < groups.length && out.length < cap; g++) {
      if (groups[g][round]) { out.push(groups[g][round]); added = true; }
    }
    if (!added) break;
  }
  return out;
}

async function smdlDetailResources(settings, params) {
  var title = smdlDetailTitle(params);
  if (!title) title = await smdlTmdbTitle(params);
  if (!title) {
    return [smdlNoticeResource(
      "SMDL：没拿到片名，先在 SMDL 搜索里搜一次片名再进详情",
      "Rex 详情页没传片名、tmdbId 也查不到中文名，网盘/TG 无从检索"
    )];
  }
  var episode = params.episode != null ? params.episode : params.episodeNumber;
  /* TG搜服务器实测 <1 秒，优先；木偶/玩偶域名多被 Cloudflare 拦且
     逐个域名串行试，可能长时间挂起。Rex 无 setTimeout 没法做超时，
     所以形态是：三站并行启动，先等 TG；TG 有结果就只纳入此刻已经
     返回的木偶/玩偶（晚到的不等，绝不拖垮整组）；TG 没结果才等
     木偶/玩偶兜底。有定时器的环境仍有超时保护（TG 6 秒/木偶玩偶 3 秒）。 */
  var siteJobs = [
    { name: "TG", job: smdlWithTimeout(tgsouSearch(title, settings), 6000, "TG搜") },
    { name: "木偶", job: smdlWithTimeout(muouSearch(title), 3000, "木偶搜索") },
    { name: "玩偶", job: smdlWithTimeout(woggSearch(title), 3000, "玩偶搜索") },
  ];
  var siteStates = siteJobs.map(function (s) {
    var state = { name: s.name, done: false, items: [], error: "" };
    state.tracked = s.job.then(
      function (items) { state.done = true; state.items = items || []; return state; },
      function (e) { state.done = true; state.error = smdlStr(e && e.message); return state; }
    );
    return state;
  });
  var tgState = await siteStates[0].tracked;
  var settled;
  if (tgState.items.length) {
    await smdlWaitStates(siteStates, 40);
    settled = siteStates.filter(function (st) { return st.done; });
  } else {
    settled = await Promise.all(siteStates.map(function (st) { return st.tracked; }));
  }
  var candidates = [];
  var seenShare = {};
  var siteNotes = [];
  function addCandidates(entry) {
    if (!entry) return;
    /* v1.3.43 标题过滤：搜索页回无关条目（首页/热门）时丢弃，
       片名字符命中率不足六成不进候选，避免匹配不上还占名额 */
    var it0 = smdlStr(entry.item.title).replace(/\s+/g, "");
    var t0 = smdlStr(title).replace(/\s+/g, "");
    if (t0 && it0.indexOf(t0) < 0) {
      /* v1.3.45 收紧：首字不对直接丢（僵尸校园≠迷尸校园），
         命中率门槛提到八成 */
      if (it0.indexOf(t0[0]) < 0) return;
      var hit0 = 0;
      for (var hi = 0; hi < t0.length; hi++) if (it0.indexOf(t0[hi]) >= 0) hit0++;
      if (hit0 / t0.length < 0.8) return;
    }
    var wantYear = parseInt(params.year || params.releaseYear || "", 10) ||
      parseInt(smdlStr(params.releaseDate || params.airDate).slice(0, 4), 10) || 0;
    var yearM = /\((\d{4})\)/.exec(it0);
    if (wantYear && yearM && Math.abs(parseInt(yearM[1], 10) - wantYear) > 6) return;
    entry.links.forEach(function (link) {
      if (["quark", "baidu", "115"].indexOf(link.pan) < 0) return;
      var key = panShareKey(link.pan, link.url);
      if (seenShare[key]) return;
      seenShare[key] = 1;
      candidates.push({
        source: entry.site.name,
        itemTitle: entry.item.title || title,
        link: link,
      });
    });
  }
  /* 收集候选也并行：TG 链接就在条目里（不用抓详情），木偶/玩偶要抓
     详情页。先等 TG 收集完，TG 已有候选时木偶/玩偶只纳入已返回的，
     详情抓取挂起的晚到不等。 */
  var collectStates = [];
  settled.forEach(function (site) {
    if (site.error) { siteNotes.push(site.name + "：" + site.error.slice(0, 50)); return; }
    var top = site.name === "TG" ? site.items : site.items.slice(0, 4);
    top.forEach(function (item) {
      var state = { siteName: site.name, done: false, entry: null };
      state.tracked = smdlWithTimeout(smdlItemPanLinks(item), 2500, site.name + "详情")
        .then(function (links) {
          state.done = true;
          state.entry = { site: site, item: item, links: links || [] };
          return state;
        })
        .catch(function (e) {
          state.done = true;
          siteNotes.push(site.name + "详情：" + smdlStr(e.message).slice(0, 50));
          return state;
        });
      collectStates.push(state);
    });
  });
  var tgCollect = collectStates.filter(function (st) { return st.siteName === "TG"; });
  await Promise.all(tgCollect.map(function (st) { return st.tracked; }));
  tgCollect.forEach(function (st) { addCandidates(st.entry); });
  var otherCollect = collectStates.filter(function (st) { return st.siteName !== "TG"; });
  if (candidates.length) {
    await smdlWaitStates(otherCollect, 40);
    otherCollect.forEach(function (st) { if (st.done) addCandidates(st.entry); });
  } else {
    await Promise.all(otherCollect.map(function (st) { return st.tracked; }));
    otherCollect.forEach(function (st) { addCandidates(st.entry); });
  }
  if (!candidates.length) {
    return [smdlNoticeResource(
      "SMDL 网盘/TG 没搜到「" + title + "」",
      siteNotes.length ? siteNotes.join("；") : "各站均无结果"
    )];
  }
  /* 有 Cookie 的先解析、TG 优先，最多并行试 3 条（有定时器每条限
     4 秒；无定时器第一条成功就返回、不等挂起的）。季数不匹配
     （如详情 S1、TG 只有 S2-S5 全集）不过滤，名称里标季数；
     集号匹配不到取第一个文件。 */
  var season = params.season != null ? params.season : params.seasonNumber;
  candidates.forEach(function (c) {
    c.score = smdlCandidateScore(title, c.itemTitle, season);
  });
  candidates.sort(function (a, b) {
    var byCookie = (panCookieFor(settings, b.link.pan) ? 1 : 0) -
      (panCookieFor(settings, a.link.pan) ? 1 : 0);
    if (byCookie) return byCookie;
    if (b.score !== a.score) return b.score - a.score;
    return (b.source === "TG" ? 1 : 0) - (a.source === "TG" ? 1 : 0);
  });
  /* 候选按网盘交错选最多 20 条：不同网盘都试到，避免前几条全耗在
     同类失败上；死链多时不在 8 条截断，继续往后试活链 */
  var tried = smdlInterleaveCandidates(candidates, 8);
  var panChains = {};
  var panDone = {};
  var failCodes = [];
  var parseJobs = tried.map(function (c) {
    var seasonLabel = smdlSeasonLabel(c.itemTitle);
    var label = c.source + (seasonLabel ? "·" + seasonLabel : "") + "·" + c.link.name;
    if (!panCookieFor(settings, c.link.pan)) {
      return Promise.resolve({
        notice: smdlNoticeResource(
          "SMDL " + label + "：请先填" + c.link.name + " Cookie",
          c.itemTitle, c.link.url
        ),
      });
    }
    var startPlay = function () { c.stage = "列目录"; return panShareFiles(settings, c.link).then(function (files) {
      var file = smdlPickPanFile(files, episode);
      if (!file) throw new Error("分享里没视频文件");
      baiduAttachSmallFile(files, file);
      c.stage = "取链";
      return panPlay(settings, file).then(function (res) {
        return (res || []).map(function (r) {
          var out = {
            name: label + "·" + r.name + "·" + panEpisodeName(file.name, 0).slice(0, 40),
            description: r.description ? r.description + "\n" + c.itemTitle : c.itemTitle,
            url: r.url,
            videoURL: r.videoURL || r.url,
          };
          /* 裸链诊断线不带 headers/playerType，映射时别补 undefined 字段 */
          if (r.customHeaders || r.headers) out.customHeaders = r.customHeaders || r.headers;
          if (r.playerType) out.playerType = r.playerType;
          return out;
        });
      });
    }); };
    /* 同网盘串行解析、不同网盘并行：并行打同一家接口易触发风控
       （百度 9019、夸克 HTTP 403），串行逐条试、死链跳下一条，
       同网盘上一条成功就跳过后面不再打接口 */
    var pan = c.link.pan;
    var chain = panChains[pan] || Promise.resolve();
    var playJob = chain.then(function () {
      if (pan === "baidu" && panDone[pan]) return [];
      return smdlWithTimeout(startPlay(), 2500, label + "解析").then(function (res) {
        if (res && res.length) panDone[pan] = true;
        return res;
      });
    });
    panChains[pan] = playJob.then(function () {}, function () {});
    return playJob
      .then(function (resources) {
        if (resources && resources.length) return { resources: resources };
        if (c.link.pan === "baidu" && panDone[c.link.pan]) return { skipped: true };
        throw new Error("未返回播放地址");
      })
      .catch(function (e) {
        var msg = smdlStr(e.message);
        var em = /errno=(-?\d+)/.exec(msg);
        var stage = /DLNA/.test(msg) ? "DLNA "
          : /wxlist/.test(msg) ? "目录wxlist "
          : /分享目录/.test(msg) ? "目录 "
          : /提取码校验/.test(msg) ? "verify "
          : /夸克分享token/.test(msg) ? "token "
          : /夸克分享目录/.test(msg) ? "目录 "
          : /夸克直取/.test(msg) ? "直取 " : "";
        failCodes.push(label + " " + stage +
          (em ? "errno=" + em[1] : msg.split("\n")[0].slice(0, 24)));
        return {
          notice: smdlNoticeResource(
            "SMDL " + label + "：" + smdlStr(e.message).split("\n")[0].slice(0, 50),
            smdlStr(e.message) + "\n" + c.itemTitle, c.link.url
          ),
        };
      });
  });
  var parseStates = parseJobs.map(function (job) {
    var state = { done: false, result: null };
    state.tracked = job.then(function (r) {
      state.done = true;
      state.result = r;
      return state;
    });
    return state;
  });
  var results;
  if (false) {
  } else {
    /* 无定时器：第一条解析成功就组装返回（带上此刻已完成的），
       挂起的那条不等；全失败才等全部完成报原因 */
    /* v1.3.39 等每个网盘至少出一条成功再返回，避免先回来的
       网盘把另一个顶掉（夸克/百度一会儿一变）。无定时器用
       TG搜接口往返当延时轮询，最多等约 60 轮，挂起的不等死。 */
    var pansWanted = {};
    tried.forEach(function (c) { if (panCookieFor(settings, c.link.pan)) pansWanted[c.link.pan] = 1; });
    var panOfState = parseStates.map(function (st, i) { return tried[i] ? tried[i].link.pan : ""; });
    function pansSatisfied() {
      var got = {};
      parseStates.forEach(function (st, i) {
        if (st.done && st.result && st.result.resources && st.result.resources.length) got[panOfState[i]] = 1;
      });
      return Object.keys(pansWanted).every(function (pan) {
        if (got[pan]) return true;
        /* 该网盘全部候选都已结束（全失败）也算满足 */
        return parseStates.every(function (st, i) { return panOfState[i] !== pan || st.done; });
      });
    }
    var waitRounds = 0;
    for (var round = 0; round < 30 && !pansSatisfied(); round++) { waitRounds = round + 1;
      await smdlYieldTurns(30);
      if (pansSatisfied()) break;
      try {
        await Widget.http.get("https://www.baidu.com/favicon.ico?ping=" + round + "x", { headers: {} });
      } catch (e) {}
    }
    await smdlYieldTurns(20);
    results = parseStates.filter(function (st) { return st.done; })
      .map(function (st) { return st.result; });
  }
  var resources = [];
  var notices = [];
  results.forEach(function (r) {
    if (r.resources) resources = resources.concat(r.resources);
    else if (r.notice) notices.push(r.notice);
  });
  /* 有可播的只给可播的；全播不了给可见占位说明原因，不抛错被吞。
     多条候选全失败时汇总每条失败短码，一眼看清试了几条、卡在哪 */
  /* v1.3.65 未回网盘明说：等待窗口内没解析完的候选旧版被静默
     丢弃，汇总只报已回的失败数，用户看成「百度没搜到」。 */
  var pendingByPan = {};
  parseStates.forEach(function (st, i) {
    if (!st.done && tried[i]) {
      var pn = tried[i].link.name;
      pendingByPan[pn] = (pendingByPan[pn] || 0) + 1;
    }
  });
  var pendingStage = "";
  parseStates.forEach(function (st, i) {
    if (!pendingStage && !st.done && tried[i] && tried[i].stage) {
      pendingStage = tried[i].link.name + "卡在" +
        (tried[i].link.pan === "baidu" && smdlBaiduStage ? smdlBaiduStage : tried[i].stage);
    }
  });
  var pendingNote = Object.keys(pendingByPan).map(function (pn) {
    return pn + "×" + pendingByPan[pn] + "未回";
  }).join(",") + (pendingStage ? "（" + pendingStage + "）" : "");
  var candByPan = {};
  candidates.forEach(function (c) { candByPan[c.link.name] = (candByPan[c.link.name] || 0) + 1; });
  var diagHead = "聚合诊断 v1.3.70：Cookie百度=" + (panCookieFor(settings, "baidu") ? "有" : "无") +
    "夸克=" + (panCookieFor(settings, "quark") ? "有" : "无") +
    "；候选" + Object.keys(candByPan).map(function (pn) { return pn + candByPan[pn]; }).join("/") +
    (pendingNote ? "；" + pendingNote : "") + "；站点=";
  if (resources.length) {
    resources[0].description = diagHead +
      siteStates.map(function (st) { return st.name + (st.done ? st.items.length + "条" : "未回") + (st.error ? "(" + st.error.slice(0, 300) + ")" : ""); }).join(",") +
      "；候选=" + candidates.map(function (c) { return c.source + c.link.name + "《" + c.itemTitle.slice(0, 20) + "》"; }).join(",") +
      "；等了" + waitRounds + "轮，候选网盘=" +
      Object.keys(pansWanted).join(",") + "，已完成解析=" +
      parseStates.filter(function (st) { return st.done; }).length + "/" + parseStates.length +
      "\n" + (resources[0].description || "");
    return smdlWithVideoURL(resources);
  }
  if (failCodes.length > 1 || pendingNote) {
    var siteDiag = diagHead +
      siteStates.map(function (st) { return st.name + (st.done ? st.items.length + "条" : "未回") + (st.error ? "(" + st.error.slice(0, 300) + ")" : ""); }).join(",") +
      "；候选=" + candidates.map(function (c) { return c.source + c.link.name + "《" + c.itemTitle.slice(0, 20) + "》"; }).join(",");
    return [smdlNoticeResource(
      "SMDL 已回" + failCodes.length + "条没出线" + (pendingNote ? "，" + pendingNote : "") + "：" + failCodes.join("；").slice(0, 60),
      siteDiag + "\n" + failCodes.join("\n") + "\n" + title,
      tried.length ? tried[0].link.url : ""
    )].concat(notices.slice(0, 2));
  }
  return notices;
}

/* Rex 播放链接结构 { videoURL, customHeaders }：资源同时带
   url 与 videoURL（同值），customHeaders 原样保留。 */
function smdlWithVideoURL(resources) {
  return (resources || []).map(function (r) {
    if (!r || typeof r !== "object") return r;
    var out = {};
    Object.keys(r).forEach(function (k) { out[k] = r[k]; });
    if (out.url && !out.videoURL) out.videoURL = out.url;
    if (out.videoURL && !out.url) out.url = out.videoURL;
    return out;
  });
}

async function loadResource(params) {
  params = params || {};
  smdlSaveSettings(params);
  var settings = smdlSettings(params);
  var link = smdlStr(params.link);
  var m = /^smdl:\/\/jinpai-play\/([^/]+)\/(.+)$/.exec(link);
  if (m) {
    var resources = await jinpaiEpisodeResources(
      settings,
      decodeURIComponent(m[1]),
      decodeURIComponent(m[2])
    );
    if (resources.length) return resources;
    throw new Error("金牌未返回播放地址");
  }
  var m2 = /^smdl:\/\/rebo-play\/(.+)$/.exec(link);
  if (m2) return smdlWithVideoURL(await reboResolve(decodeURIComponent(m2[1])));
  var m3 = /^smdl:\/\/dongpiandi-play\/([^/]+)\/(.+)$/.exec(link);
  if (m3) return smdlWithVideoURL(await dongpiandiResolve(m3[1], decodeURIComponent(m3[2])));
  var m4 = /^smdl:\/\/pan-play\/(.+)$/.exec(link);
  if (m4) return smdlWithVideoURL(await panPlay(settings, JSON.parse(decodeURIComponent(m4[1]))));
  var m5 = /^smdl:\/\/pan-notice\/([^/?#]+)(?:\?msg=([^&]+))?$/.exec(link);
  if (m5) {
    var panNames = { quark: "夸克", baidu: "百度", "115": "115" };
    throw new Error(
      m5[2]
        ? decodeURIComponent(m5[2])
        : "请先在模块全局参数里填" + (panNames[m5[1]] || m5[1]) + " Cookie，再重新打开详情"
    );
  }
  var isDetailContext = params.tmdbId != null || params.imdbId != null ||
    params.title || params.seriesName || params.season != null || params.episode != null ||
    params.seasonNumber != null || params.episodeNumber != null;
  if (isDetailContext) return smdlWithVideoURL(await smdlDetailResources(settings, params));
  var url = smdlStr(params.videoUrl) || (/^https?:\/\//.test(link) ? link : "");
  if (url) return smdlWithVideoURL([{ name: "直链", url: url }]);
  return [];
}
