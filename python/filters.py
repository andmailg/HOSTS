import re
import os
import tldextract
import requests
from config import (
    TLDEXTRACT_CACHE_DIR, RELATED_APEXES, HOST_HINT_BONUS,
    UNPROTECTED_CLEAN0_MIN_AD, RATIO_BLOCK, MARGIN_BLOCK,
    PROTECTED_REVIEW_MIN_AD, PROTECTED_REVIEW_RATIO,
)

# Отключаем SSL-верификацию для tldextract (корпоративный SSL-сертификат)
# Включается только явно: TLDEXTRACT_INSECURE=1 (на GitHub Actions не нужно).
if os.environ.get("TLDEXTRACT_INSECURE") == "1":
    _original_get = requests.get
    def _patched_get(*args, **kwargs):
        kwargs['verify'] = False
        return _original_get(*args, **kwargs)
    requests.get = _patched_get

_extract = tldextract.TLDExtract(cache_dir=str(TLDEXTRACT_CACHE_DIR))

# =============================================================================
# 1. ПРИЗНАКИ В URL ЗАПРОСОВ (идут в скоринг, см. urlscan_client.collect_scan_verdicts)
# =============================================================================
# Сильные признаки рекламы: специфичные пути/параметры рекламных запросов (+40 к ad_score и +1 к strong).
# Именно «strong» отличает реальную рекламу от обычного стороннего скрипта (CDN, виджет, API).
AD_STRONG_PATTERNS = [
    r"/pagead/", r"adsbygoogle", r"/gampad/", r"/ima3(\.js|/)", r"/(show|get)_?ads?\b",
    r"/adview\b", r"/adserver", r"/ads?/", r"/adv(ert)?/", r"/banners?/",
    r"/(openrtb2?|ortb)\b", r"prebid", r"/rtb/", r"/vast\b", r"/vmap\b", r"/vpaid\b",
    r"/(usersync|user_sync|user-sync|idsync|id_sync|cookiesync|cookie_sync|cookie-sync|setuid)\b",
    r"/(imp|impression)s?[/?]", r"/pixel(\.gif|\.png|\?|/)", r"/beacon\b",
    r"[?&]gdpr(_consent)?=", r"[?&]us_privacy=",              # типичные хвосты cookie-sync запросов
    r"/(ads|adv|adsbygoogle|gpt)\.js",
]

# Признаки трекеров/аналитики (+30 к ad_score, как и раньше).
AD_TRACKER_PATTERNS = [
    r"\/metrika\/", r"\/hit;", r"tracker\.", r"header-bidding", r"\/ads\/system\/",
    r"sync-loader", r"analytics", r"counter", r"gnezdo\.ru", r"fundingchoices",
    r"\/cm\.", r"context\.js", r"telemetry", r"adriver", r"bs\.serving-sys", r"advert", r"adfox",
    r"embeds\.rambler",
    r"mc\.yandex\.[a-z]+/watch", r"/collect\b", r"clickstream",
    r"gotrck",

    # --- Специфичные рекламные пути Росбалта/СМИ2 ---
    r"smi2\.ru\/newdata\/",
    r"\/advert\/",
    r"\/banners\/",
]

# 
SYSTEM_ASSETS_PATTERNS = [
    r"\/dist\/client\/assets\/", r"\/dist\/client\/fonts\/", r"\/scrooge-client\/",
    r"\.hsmedia\.ru",
    r"\.bbci\.co\.uk", r"\.bbc\.co\.uk",
    r"\.thetruestory\.news", r"cdn.*iportal\.ru",
    r"vtb\.ru",
    r"\.onesignal\.com", r"\.googleapis\.com", r"userapi\.com", r"x\.com",
    r"yahoo\.[a-z]+", r"yahoofinance\.[a-z]+",
    r"ya\.[a-z]+", r"yandex\.[a-z]+", r"yastatic-net\.[a-z]+", r"yadro\.ru",
    r"chat\.mirtesen\.ru",
    r"privacy-cs\.mail\.ru",
]

_COMPILED_STRONG = [re.compile(p, re.IGNORECASE) for p in AD_STRONG_PATTERNS]
_COMPILED_TRACKER = [re.compile(p, re.IGNORECASE) for p in AD_TRACKER_PATTERNS]
_COMPILED_SYSTEM = [re.compile(p, re.IGNORECASE) for p in SYSTEM_ASSETS_PATTERNS]

def url_is_strong_ad(url):
    return any(p.search(url) for p in _COMPILED_STRONG)

def url_is_tracker(url):
    return any(p.search(url) for p in _COMPILED_TRACKER)

def url_is_system_asset(url):
    return any(p.search(url) for p in _COMPILED_SYSTEM)

# --- Паттерны для детекции динамических хэш-поддоменов ---
_IS_HASH_PATTERNS = [
    re.compile(r"^[a-fA-F0-9]{32,40}"),                         # MD5 (Google safeframe и др.)
    re.compile(r"^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-"),             # Часть UUID
    re.compile(r"^\d{6,63}"),                                   # Чисто числовые ID от 6 знаков
    re.compile(r"^rr\d+-+sn-[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)?"),
    re.compile(r"^px[a-zA-Z0-9]+"),                             # telecid.ru
    re.compile(r"^.*\.darnuid\.imrworldwide\.com"),
]

# =============================================================================
# 2. НИКОГДА НЕ БЛОКИРОВАТЬ (уровень A): чистая инфраструктура — CDN, библиотеки, шрифты,
#    видеоплееры, фото/файлохостинги. Совпадение: точный домен или любой поддомен.
#    Сюда НЕ входят рекламные сервисы (googlesyndication, googletagmanager, smartadserver, lijit,
#    liadm, cloudflareinsights, html-load, openfpcdn ...): раньше они были в белом списке
#    и поэтому проходили как «OK» при любом ad-рейтинге. Теперь они в чёрном списке.
#    Чёрный список проверяется РАНЬШЕ этого списка.
# =============================================================================
NEVER_BLOCK_DOMAINS = [

    # === Ad-Shield ===
    "content-loader.com", "html-load.com", "error-report.com", "btloader.com",

    # === Цифры / Прочее ===
    "1c.ai", "1c.ru", 

    # === A ===
    "adobedtm.com", "acast.com", "akamaized.net", "akamaihd.net",
    "amazon.com", "amazonaws.com", "ampproject.org", "apple.com",
    "apptracer.ru", "aspnetcdn.com", "awin1.com",  "awswaf.com",
    
    # === B ===
    "backblazeb2.com", "banki.ru", "bankrate.com", "bazr.ru", "bbc.com", "bbc.co.uk",
    "bbci.co.uk", "bbcverticals.com", "bunny.net", "boltdns.net",
    "brightcove.com", "brightcove.net", "brightcovecdn.com", "browser-intake-datadoghq.com",

    # === C ===
    "cdn-vk.com", "cdn-vk.ru", "cdninstagram.com", "cdnvideo.ru",
    "clarium.io", "cloudflare.com", "cloudflarestream.com", "cloudflareinsights.com",
    "cloudfront.net", "cookielaw.org", "createjs.com", "cyllene.co",
    
    # === D ===
    "dailymotion.com", "ddos-guard.net", "debugbear.com", "deutsche-bank.de",
    "disquscdn.com", "dmcdn.net", "dropcatch.com", "dzeninfra.ru",

    # === E ===
    "e-planning.net", "eaglecdn.com", "example.com",

    # === F ===
    "flourish.studio", "futalis.de", "futurecdn.net", "fyrst.de",
    
    # === G ===
    "geoip-js.com", "google.com", "googlevideo.com", "googleusercontent.com", "gpmdata.ru",
    "gstatic.com", "gvt1.com", "googletagmanager.com",

    # === H ===
    "hsmedia.ru",
    
    # === I ===
    "imgchest.com", "imgsmail.ru", "ipapi.co", "infogram.com",
    "inmobi.com", "iportal.ru", "ixbt.site", "ixbt.video",
    "ixbt.online",

    # === J ===
    "jivo.ru", "jivosite.com", "jquery.com", "jsdelivr.net",
    "jwplayer.com", "jwplatform.com", "jwpcdn.com", "jwpltx.com",
    "jwpsrv.com",
    
    # === K ===
    "cackle.me", "kinescope.io", "kinescopecdn.net", "kpcdn.net",

    # === L ===
    "licdn.com", "live-video.net",

    # === M ===
    "mapgenie.io", "mave.digital", "maxblue.de", "media-amazon.com",
    "mindbox.ru", "mos.ru", "mt.ru", "mtdata.ru",
    "mtml.ru", "mycdn.me", "mzstatic.com",
    
    # === N ===
    "net.ru", "nflximg.net", "nnmstatic.win",
    
    # === O ===
    "oauth.tg.dev", "okcdn.ru", "okko.tv", "on.aws",
    "oncehuman.game", "onesignal.com", "onetrust.com",
    "openstreetmap.org", "optimizely.com",
    
    # === P ===
    "piano.io", "pic4net.com", "plyr.io", "postbank.de",
    "pravo.ru", "privacymanager.io", "privacy-center.org", "privacy-mgmt.com",
    "pushwoosh.com",
    
    # === R ===
    "rackcdn.com", "recaptcha.net", "rferl.org", "rbk.ru",
    "redditmedia.com", "riddle.com", "rutubelist.ru", "rtbcdn.ru",
    
    # === S ===
    "sber.ru", "sberbank.ru", "sberdevices.ru", "scdn.co",
    "cdnjs.smi2.ru", "searchbooster.io", "selcdn.ru", "sentry-saas.rambler-co.ru",
    "sentry.io", "servicepipe.tech", "shazoo.ru", "sketchfab.com",
    "spotifycdn.com", "squarespace.com", "squarespace-cdn.com", "sqspcdn.com",
    "ssl-images-amazon.com", "supercdn.ru",

    # === T ===
    "t-static.ru", "t.me", "t2.ru", "tbank.ru", "telegram.org",
    "telesco.pe", "tiktokcdn-us.com", "tildaapi.com", "tildacdn.com",
    "timepad.ru", "tinypass.com", "travelatacdn.ru", "travelpayouts.com", "trustarc.com",
    "truste.com", "ttwstatic.com", "twimg.com", "twitter.com",
    
    # === U ===
    "u-login.com", "unpkg.com", "uri.sh", "uxfeedback.ru",
    
    # === V ===
    "viafoura.co", "viafoura.net", "vimeo.com", "vimeocdn.com",
    "viqeo.tv", "vk-cdn.net", "vkcloud-storage.ru", "vk-portal.net", "vk.ru",
    "vk.com", "vk.me", "vk.team", "vkuser.net",
    "vkuseraudio.net", "vkuserphoto.ru", "vkusernet.ru", "vkvideo.ru",
    "vkvd.net", "vtb.ru",

    # === W ===
    "website-files.com", "withgoogle.com",
    
    # === Y ===
    "yadro.ru", "yandexcloud.net", "yapfiles.ru", "yastatic.net",
    "yimg.com", "ytimg.com", "yuga.ru", "youtube.com",

    # === Z ===
    "ziffstatic.com", "zvuk.com",
]

# =============================================================================
# 3. ЗАЩИЩЁННЫЕ СЕМЕЙСТВА (уровень B): крупные портальные экосистемы и сайты-источники.
#    Корень (apex и www.apex) блокировать нельзя — сломается сам сервис, но ПОДДОМЕНЫ блокируются, если
#    они в чёрном списке, имеют рекламный признак в имени (analytics.*, cm.*, ssp.*, stats.* ...)
#    или у них заметный перевес рекламных очков (см. decide()).
#    Раньше эти домены целиком лежали в белом списке — поэтому analytics.iportal.ru с ad=6510, clean=0
#    и cm.a.mts.ru с ad=252, clean=0 попадали в OK.
#    Семейства yandex.* и google.* определяются по apex (см. is_protected).
# =============================================================================
PROTECTED_FAMILIES = [

    # === Цифры / Прочее ===
    "1mi.media", "1mi-media.ru",

    # === A ===
    "azureedge.net", "azurefd.net",

    # === B ===
    "bazr.ru", "b-cdn.net", "beeline.ru", "bing.com",

    # === C ===
    "championat.com", "cnews.ru", "coub.com",

    # === D ===
    "directupload.eu", "disqus.com", "docuchat.io", "dzen.ru",

    # === E ===
    "e1.ru", "eda.ru", "euronews.com",

    # === F ===
    "facebook.net", "facebook.com", "fastpic.org", "fishki.net",
    "fontanka.ru",

    # === G ===
    "gazeta.ru", "gazeta.press", "gear-hub.ru", "googleapis.com", ".goog",

    # === J ===
    "justwatch.com", "js7k.com",

    # === H ===
    "hostingkartinok.com", "hostingradio.ru", 

    # === I ===
    "ia.box", "imageban.ru", "ign.com", "ignimgs.com", "imgria.ru", "infox.ru",
    "insales.com", "insales-shop.ru", "instagram.com", "interfax.ru",
    "ixbt.com", "iz.ru",

    # === K ===
    "knightlab.com", "kp.ru", "kraeuterhaus.de",

    # === L ===
    "lenta.ru", "linkedin.com",

    # === M ===
    "mail.ru", "media-trend.mail.ru", "mk.ru", "mkb.ru",
    "mradx.net", "mts.ru", "mirtesen.ru",

    # === N ===
    "ngs.ru", "ntv.ru",

    # === O ===
    "oath.com", "odnoklassniki.ru", "ok.ru", "onelink.me",

    # === P ===
    "pikabu.ru",

    # === Q ===
    "quotiq.ru",

    # === R ===
    "rambler.ru", "rakuten.com", "rarus.ru", "rbc.ru", "reddit.com",
    "retail.ru", "ria.ru", "rosbalt.ru", "rutracker.cc",
    "rutube.ru",

    # === S ===
    "sbrf.ru", "sendsay.ru", "setka.news", "sports.ru", "spot.im", "spotify.com",

    # === T ===
    "t-j.ru", "tinkoffjournal.ru", "tbank-online.com", "tchibo.de", "techradar.com",
    "temu.com", "thetruestory.news", "tiktok.com", "tinkoff.ru",
    "tourdom.ru", "travelata.ru", "tvc.ru", "twitter.com",

    # === U ===
    "userapi.com",

    # === V ===
    "vdmsti.ru", "vedomosti.ru",

    # === W ===
    "wi-fi.ru", "wildberries.ru", "wistia.com",

    # === X ===
    "x.com",

    # === Y ===
    "yahoo.com", "yahoo.net", "yahoofinance.com", "ya.ru",
    "yandex.net", "yandex.ru", "yastatic-net.ru", "yap.ru",
    "yaplakal.com",

    # === Z ===
    "zaymer.ru",
]

# =============================================================================
# 4. ЧЁРНЫЙ СПИСОК ПО APEX: рекламные/трекерные компании целиком (домен и все поддомены).
#    Нужен для сервисов, которые в логе висели как OK из-за малой выборки (1-2 запроса).
# =============================================================================
AD_APEX_BLACKLIST = [
    # === Цифры / Прочее ===
    "1dmp.io", "2xclick.ru", "2mdn.net", "24smi.net", "24smi.info",
    "33across.com", "3lift.com", "4dex.io", "360yield.com",
    "360playvid.com",

    # === A ===
    "a-mo.net", "a-mx.com", "a-traffic.net", "adkit-advertising.amazon", "adsboosters.xyz", "advideo.ru",
    "adxe.com", "acuityplatform.com", "acint.net", "addthis.com",
    "ad-delivery.net", "addslice.com", "adentifi.com", "adform.net", "adhaven.com",
    "adhigh.net", "adiam.tech", "adition.com", "adkernel.com",
    "adlook.online", "adlook.tech", "admanmedia.com", "admaster.cc",
    "admatic.com.tr", "admatic.de", "admixer.net", "adnxs.com",
    "adscale.de", "adseedtech.com", "adsafeprotected.com", "adspector.io", "adsource.pro",
    "adsp.io", "adsrvr.org", "adswizz.com", "adtarget.biz", "advcake.ru",
    "adverticum.com", "adfox.ru", "adx.com.ru", "agkn.com",
    "aidata.io", "alcmpn.com", "alfasense.com", "amazon-adsystem.com",
    "amx1.net", "aniview.com", "apester.com", "appier.net",
    "appsflyer.com", "appsflyersdk.com", "applovin.com", "api-taboola.com", "arcspire.io",
    "atlas5.co", "atwola.com", "axis-marketplace.com",

    # === B ===
    "bannernow.com", "bestdahlia.com", "betweendigital.com", "bidderstack.com",
    "bidswitch.net", "bidvol.com", "binsiad.com", "blismedia.com",
    "blockboardtech.com", "bmtrcs.com", "brandmetrics.com", "bricks-co.com",
    "bumlam.com", "buzzoola.com", "bringads.ru", "btrll.com",

    # === C ===
    "casalemedia.com", "chartbeat.net", "chartbeat.org", "ck-ie.com",
    "clickagy.com", "cobra-code.ru", "colossusssp.com", "connatix.com", "connexity.net",
    "contentspread.net", "contextweb.com", "coolbonsai.com", "cootlogix.com",
    "cpx.to", "creativecdn.com", "criteo.com", "criteo.net",
    "crashguard.me", "crwdcntrl.net", "ctnsnet.com", "cxense.com",

    # === D ===
    "datacygnal.io", "demdex.net", "digitaltarget.ru", "dmpxs.com", "dmxleo.com", "dotmetrics.net",
    "dotomi.com", "doubleclick.net", "doubleverify.com", "dv.tech",
    "dynotech.io",

    # === E ===
    "eskimi.com", "everesttech.net", "exelator.com", "eyeota.net",

    # === F ===
    "facecast.net", "feedad.com", "fidelity-media.com", "flashtalking.com", "fpjscdn.net",
    "fwmrm.net", "ftd.agency",

    # === G ===
    "gamoshi.io", "giraff.io", "giraff.media", "gnezdo.ru",
    "gonet-ads.com", "google-analytics.com", "googleadservices.com", "googleoptimize.com",
    "googlesyndication.com", "googletagservices.com", "gssprt.jp", "gumgum.com", "gwallet.com",

    # === H ===
    "hbrd.io", "hybrid.ai",

    # === I ===
    "i18n-pglstatp.com", "ibytedtos.com", "ib-ibi.com", "id5-sync.com", "ifedata.ru", "imrworldwide.com",
    "indexww.com", "infolinks.com", "infox.sg", "ingage.tech", "injectoften.com",
    "insiad.com", "intent.ai", "intentiq.com",
    "iqm.com", "iqzone.com",

    # === J ===
    "jumptrk.org",

    # === K ===
    "kargo.com", "klkmdsync.site", "kombinat.digital", "kontext.so",
    "krushmedia.com", "krxd.net", "kueezrtb.com",

    # === L ===
    "lentainform.ru", "liadm.com", "lijit.com", "linkssp.ru",
    "lkqd.net", "lovingflag.com", "loopme.me", "lotus-dsp.ru",

    # === M ===
    "marphezis.com", "marketgid.com", "measureadv.com", "media.net",
    "media6degrees.com", "mediadash.ru", "mediagotechnology.com", "mediago.io",
    "mediaintelligence.de", "mediaplex.com", "mediapunch.ru", "mediascope.net",
    "mediatoday.ru", "merequartz.com", "mgid.com", "ml314.com",
    "mobilefuse.com", "moatads.com", "mobkoi.com", "moe.video",
    "mookie1.com", "mousestone.biz", "moviead55.ru", "mpartner.digital",
    "mpsuadv.ru", "mrgcdn.ru", "myweb3id.io",

    # === N ===
    "nativetouch.io", "new-programmatic.com", "nextmillmedia.com", "nexus-network-systems.com",
    "ninthdecimal.com", "nodals.io",

    # === O ===
    "odsp.net", "ohmy.bid", "olanola.com",
    "omnitagjs.com", "omtrdc.net", "onetag-sys.com",
    "openfpcdn.io", "openx.net", "openssp.ru", "openwebmedia.org",
    "openwebmp.com", "opti-digital.com", "optidigital.com",
    "orbitatech.io", "otm-r.com", "outbrain.com", "outbrainimg.com",

    # === P ===
    "pangle-b.io", "pathtosuccess.global", "perfluence.net", "permutive.app", "permutive.com",
    "pippio.com", "pix.pub", "playdigo.com", "plusoneads.com", "polarcdn-terrax.com ",
    "postrelease.com", "popin.cc", "presage.io", "primis.tech", "prmutv.co", "pro-market.net",
    "prodmp.ru", "profilemkt.com", "programmatica.com", "programmaticx.ai",
    "pubmatic.com", "punchmedia.ru", "push4site.com", "positivecello.com",

    # === Q ===
    "q-bid.ru", "qtarget.tech", "quantserve.com",

    # === R ===
    "relap.io", "rfihub.com", "rlcdn.com", "rqtrk.eu",
    "rtactivate.com", "rtbwave.com", "rtbwise.com", "rubiconproject.com",
    "rutarget.ru", "r-99.com", "rtbplatforma.ru",

    # === S ===
    "sape.ru", "sascdn.com", "scorecardresearch.com", "securedvisit.com",
    "seedtag.com", "semasio.net", "servenobid.com",
    "sharethrough.com", "silvermob.com", "simpli.fi", "sitescout.com",
    "skimresources.com", "skcrtxr.com", "smartadserver.com", "smartcallback.ru",
    "smartytech.io", "smi2.ru", "smi2cdn.ru", "smi2.net",
    "smilewanted.com", "sonobi.com", "sparrow.ru", "sportradarserving.com",
    "spotxchange.com", "springserve.com", "srvsynd.com", 
    "stableid.online", "stellormedia.com", "stbid.ru", "stickyadstv.com", "sundaysky.com",
    "suprion.ru", "svk-native.ru", "syncingbridge.com",

    # === T ===
    "taboola.com", "tagsrvcs.com", "tapad.com", "tappx.com", "targetads.io",
    "targetrtb.com", "teads.tv", "teads-xo.com", "telecid.ru",
    "terratraf.com", "thrtle.com", "tns-counter.ru",
    "traffaret.com", "trafmag.com", "tracookiepixel.xyz", "travelaudience.com",
    "tremorhub.com", "trustedstack.com", "turn.com", "tynt.com",

    # === U ===
    "udsp.io", "uncn.jp", "undertone.com", "upravel.com", "usbrowserspeed.com",
    "useinsider.com", "usevi.net", "ussp.io", "utraff.com", "utraff.info",
    "uuidksinc.net",

    # === V ===
    "vanilla.tools", "vdo.ai", "vdsprts.ru", "videohead.tech", "videonow.ru", "viadata.store",
    "vidoomy.com", "viisfxlg.com", "vigo.tech", "vindicosuite.com",
    "vistarsagency.com", "visiblemeasures.com", "vk-analytics.ru",
    "voxexchange.io",

    # === W ===
    "weborama.fr", "weborama-tech.ru", "weborama.io", "webvisor.org",
    "whiteboxdigital.ru", "woodfrost.info",

    # === X ===
    "xoalt.com",

    # === Y ===
    "yandexadexchange.net", "yellowblue.io", "yieldmo.com", "ymmobi.com",

    # === Z ===
    "zdbb.net", "zemanta.com", "zeotap.com", "zeropartyforms.com", "zeus.ad",
    "zucks.net",
]

# Дополнительные точечные правила для хостов внутри «защищённых» семейств
# (подмножество рекламной/телеметрической инфраструктуры Яндекса, VK/Mail.ru, МТС, Рамблера, Yahoo и др.)
STRICT_SUBDOMAINS_BLACKLIST_PATTERNS = [
    # === A ===
    r"^cs\.agency2\.ru$",
    r"^daf\.xp\.apple\.com$",
    r"^adsdkprod\.azureedge\.net$",

    # === B ===
    r"^(?:gogotracker|gotrck)\.b-cdn\.net$",

    # === C ===
    r"^cnb\.cnews\.ru$",

    # === D ===
    r"^ssp\.disqus\.com$",

    # === E ===
    r"^l\.euronews\.com$", r"^stat\.tech\.euronews\.com$",

    # === G ===
    r"^(?:adservice|fundingchoicesmessages)\.google\.com$",  # Google Funding Choices (anti-adblock стена)
    r"^(?:appsgrowthpromo-pa|imasdk)\.googleapis\.com$",     # Google IMA SDK (видеореклама)
    r"^adserver.gear-hub.ru$",
    r"^mediation\.goog$",

    # === H ===
    r"^px\.hsmedia\.ru$",                              # Медиа-трекер Hearst Shkulev Media

    # === I ===
    r"^rb\.infox\.ru$",
    r"(?:^|\.)media-advcycle\.imgsmail\.ru$",
    r"^counter\.insales\.com$",

    r"^px\.ads\.linkedin\.com$",

    # === M ===
    (   # mail.ru
        r"^(?:"
        r"ad|reklama|rs|privacy-cs|"
        r"media-(?:sensor|stat)"
        r")\.mail\.ru$"
    ),
    r"(?:^|\.)a\.mts\.ru$",                              # МТС Реклама: cm.a.mts.ru, api.a.mts.ru, static.a.mts.ru

    # === O ===
    r"^impressions\.onelink\.me$",
    r"^t\.adx\.opera\.com$",                           # Рекламный движок встроенной рекламы браузера Opera
    r"^cs\.openwebmp\.com$",                           # Cookie-sync OpenWeb
    #r"^cdn\.onesignal\.com$",
    #r"^geolocation\.onetrust\.com$",

    # === R ===
    (   # rambler.ru
        r"^(?:"
        r"pixel|ssp\d*|api\.vp|cs|vp|"
        r"rcm(?:-tr|-js)?|mpx\d*|sync"
        r")\.rambler\.ru$"
    ),
    r"^(?:goya|ssp|a)\.rutube\.ru$",
    r"(?:^|\.)log\.rutube\.ru$",
    r"^yandex-(?:dmp-)?sync\.rutarget\.ru$",           # Синхронизация Яндекса на Rutarget
    r"^a\.ria\.ru$",
    r"^rmp\.rakuten\.com$", 

    # === S ===
    r"^ext\.clickstream\.sbrf\.ru$",                   # Clickstream Сбера
    r"^(target|exad)\.smi2\.[a-z]+$",
    r"^api-ssp\.spot\.im$",
    r"^static2\.tinkoffjournal\.ru$",
    r"^hawk\.techradar\.com$",

    # === T ===
    r"^tagm\.tchibo\.de$",
    r"^hawk\.techradar\.com$",                         # Телеметрия Future plc
    r"^as\.tbank-online\.com$",
    r"^static2\.tinkoffjournal\.ru$",
    r"^sentry\.travelata\.ru$",

    # === V ===
    r"^stats?\.vk-portal\.net$",                       # Статистика VK
    r"^(?:stats|metrics)\.viqeo\.tv$",

    # === W ===
    r"^ads-media\.wildberries\.ru$",

    # === Y ===

    # === Yahoo ===
    r"(?:^|\.)(?:pbd|pbs|ssp|bats\.video)\.yahoo.com$",
    r"^analytics.*\.yahoo\.[a-z]+$",

    # === Yandex ===
    (
        r"(?:^|\.)(?:"
        r"an|mc|mdd|ads|awaps|bs|context|direct|pagead"
        r")\.yandex\.[a-z]+$"
    ),
    r"(?:^|\.)log\.strm\.yandex\.[a-z]+$",

    # === Префиксы ===
    r"^gurgle\.[a-z0-9.\-]+$",                         # Телеметрия Ziff Davis / IGN
    r"^(kraken(-[a-z0-9]+)?)\.[a-z0-9.\-]+$",          # kraken.* — рекламная/аналитическая платформа (Рамблер, IGN/Ziff Davis)
    r"^pagead\d*\.",                                   # pagead2.* и аналоги (google.com / pagead)
]

_COMPILED_BLACKLIST_PATTERNS = [re.compile(pat, re.IGNORECASE) for pat in STRICT_SUBDOMAINS_BLACKLIST_PATTERNS]

# Уровни решения
BLOCK, REVIEW, ALLOW = "block", "review", "allow"


def _extract_domain_regex(url):
    match = re.search(r"https?://([^/:]+)", url)
    return match.group(1).lower() if match else None

def get_apex_domain(url):
    if not url or url.startswith("data:"):
        return None
    try:
        extracted = _extract(url if url.startswith(("http://", "https://")) else f"http://{url}")
        if extracted.domain and extracted.suffix:
            return f"{extracted.domain}.{extracted.suffix}"
    except Exception:
        pass
    domain = _extract_domain_regex(url)
    return domain if domain else None

def _in_list(domain, entries):
    """Точное совпадение или поддомен записи (а не подстрока: notyahoo.com != yahoo.com)."""
    return any(domain == e or domain.endswith("." + e) for e in entries)

def is_hard_blacklisted(domain):
    """True, если домен (или его apex) явно в чёрном списке: AD_APEX_BLACKLIST или STRICT_SUBDOMAINS_BLACKLIST_PATTERNS.
    Такие домены блокируются независимо от скоринга и белых списков."""
    domain = domain.lower().strip().rstrip(".")
    if _in_list(domain, AD_APEX_BLACKLIST):
        return True
    apex = get_apex_domain(domain)
    return any(pat.search(domain) or (apex and pat.search(apex)) for pat in _COMPILED_BLACKLIST_PATTERNS)

def is_protected(domain, apex=None):
    """Домен принадлежит «защищённому семейству»: корень блокировать нельзя, поддомены — по признакам."""
    apex = apex or get_apex_domain(domain) or domain
    if apex.startswith("google.") or apex.startswith("yandex."):
        return True
    return _in_list(domain, PROTECTED_FAMILIES)

def is_never_block(domain):
    return _in_list(domain, NEVER_BLOCK_DOMAINS)

def is_same_site(url, seed_apex):
    """True, если URL принадлежит сайту сида: тот же apex-домен (любой поддомен) или явно связанный из RELATED_APEXES."""
    apex = get_apex_domain(url)
    if not apex or not seed_apex:
        return False
    return apex == seed_apex or apex in RELATED_APEXES.get(seed_apex, ())

# --- Рекламные признаки в имени хоста ---
_AD_HOST_LABELS = {
    "ad", "ads", "adx", "adv", "adserver", "adserv", "adsrv", "adtech", "adnetwork",
    "ssp", "dsp", "dmp", "rtb", "bid", "bidder", "prebid", "pixel", "px",
    "sync", "usersync", "idsync", "cookiesync", "cm", "match",
    "track", "tracker", "tracking", "beacon", "collect", "counter",
    "analytics", "metrika", "metrics", "telemetry", "stat", "stats", "clickstream",
}
_AD_LABEL_SUFFIX_RE = re.compile(r"[a-z]{2,}(ssp|dsp|rtb)$")   # ussp, amxrtb, colossusssp, kueezrtb

def host_ad_hint(domain):
    """True, если среди меток хоста (без TLD, с разбиением по дефису, без хвостовых цифр) есть рекламный термин:
    ads, ssp, dsp, rtb, px, sync, cm, analytics, stats ..."""
    for part in domain.lower().split(".")[:-1]:
        for label in part.split("-"):
            label = re.sub(r"\d+$", "", label)
            if label in _AD_HOST_LABELS or _AD_LABEL_SUFFIX_RE.match(label):
                return True
    return False

def service_group_key(domain):
    """Ключ «одного сервиса»: реплики вида hal9000.x.net / hal90005.x.net, px2.x.pro / px4.x.pro, cs13.x.ru / cs2.x.ru
    получают общий ключ (первая метка без хвостовых цифр). У доменов 2-го уровня ключ — сам домен."""
    domain = domain.lower().strip()
    parts = domain.split(".")
    if len(parts) < 3:
        return domain
    stripped = re.sub(r"\d+$", "", parts[0]) or "#"
    return ".".join([stripped] + parts[1:])


def decide(domain, score=None, own_site=False):
    """
    Единое решение по домену. Возвращает BLOCK (идёт в hosts), REVIEW (не блокируется, показывается в логе
    для ручного решения) или ALLOW.

    Порядок проверок:
      1. Чёрный список (apex-список и регулярки)  -> BLOCK. Проверяется ПЕРВЫМ, белые списки его не перекрывают.
      2. Чистая инфраструктура (NEVER_BLOCK)       -> ALLOW.
      3. Защищённые семейства и «свой» сайт сида: корень -> ALLOW; поддомен с рекламным признаком
         в имени / сильными рекламными URL и перевесом ad над clean -> BLOCK.
      4. Остальные (неизвестные сторонние домены): clean == 0 и хоть какой-то рекламный след -> BLOCK;
         иначе перевес ad над clean по порогам.
    score: {"clean_score", "ad_score", "strong", "hint"}; None — данных нет (старые записи hosts, схлопнутые хэши).
    """
    domain = domain.lower().strip().rstrip(".")
    if is_hard_blacklisted(domain):
        return BLOCK
    if is_never_block(domain):
        return ALLOW

    apex = get_apex_domain(domain) or domain
    protected = own_site or is_protected(domain, apex)
    is_root = domain == apex or domain == f"www.{apex}"
    hint = host_ad_hint(domain) or bool(score and score.get("hint"))

    if score is None:
        if protected:
            return BLOCK if (hint and not is_root) else ALLOW
        return BLOCK

    clean = score.get("clean_score", 0)
    ad = score.get("ad_score", 0)
    strong = score.get("strong", 0)

    if protected:
        if is_root:
            return ALLOW
        if hint:
            return BLOCK if ad >= clean else REVIEW
        if strong:
            if ad > clean * RATIO_BLOCK + MARGIN_BLOCK:
                return BLOCK
            return REVIEW if ad > clean else ALLOW
        # Без признаков в имени и без сильных URL: автоматически не блокируем (скоринг считает «рекламой»
        # любой сторонний скрипт/API — news.google.com, api.vkvideo.ru, cs.rambler.ru), но сильный перекос
        # выносим в REVIEW, чтобы решение принял человек (добавить в чёрный список или оставить).
        if ad >= PROTECTED_REVIEW_MIN_AD and (clean == 0 or ad > clean * PROTECTED_REVIEW_RATIO):
            return REVIEW
        return ALLOW

    # Неизвестный сторонний домен
    if hint or strong:
        return BLOCK if ad >= clean else REVIEW
    if clean == 0:
        return BLOCK if ad >= UNPROTECTED_CLEAN0_MIN_AD else ALLOW
    if ad > clean * RATIO_BLOCK + MARGIN_BLOCK:
        return BLOCK
    return REVIEW if ad > clean else ALLOW

def should_block_domain(domain, page_apex=None, score=None, own_site=False):
    """Совместимая обёртка: True, если decide() даёт BLOCK."""
    if page_apex and not own_site:
        d = domain.lower().strip()
        own_site = get_apex_domain(d) == page_apex or f"www.{d}" == page_apex
    return decide(domain, score=score, own_site=own_site) == BLOCK


def classify_session(domain_stats):
    """
    Единое решение по домену на основе очков со ВСЕХ страниц сессии (а не последней страницы).
    domain_stats: {domain: {"clean_score", "ad_score", "strong", "pages", "own_site"}}.
    Реплики одного сервиса (service_group_key) оцениваются по суммарным очкам группы;
    рекламный признак в имени хоста добавляет HOST_HINT_BONUS один раз на группу.
    Возвращает (ad_domains, review_domains, clean_domains); в записях clean_score/ad_score — итоговые очки решения.
    """
    groups = {}
    for d in domain_stats:
        groups.setdefault(service_group_key(d), []).append(d)

    ad_domains, review_domains, clean_domains = {}, {}, {}
    for members in groups.values():
        clean = sum(domain_stats[m].get("clean_score", 0) for m in members)
        ad = sum(domain_stats[m].get("ad_score", 0) for m in members)
        strong = sum(domain_stats[m].get("strong", 0) for m in members)
        own_site = any(domain_stats[m].get("own_site") for m in members)
        hint = any(host_ad_hint(m) for m in members)
        if hint:
            ad += HOST_HINT_BONUS
        for d in members:
            entry = {
                "clean_score": clean, "ad_score": ad, "strong": strong,
                "pages": domain_stats[d].get("pages", 1),
                "group": len(members), "hint": hint,
            }
            level = decide(d, score=entry, own_site=own_site)
            if level == BLOCK:
                ad_domains[d] = entry
            elif level == REVIEW:
                review_domains[d] = entry
            else:
                clean_domains[d] = entry
    return ad_domains, review_domains, clean_domains

def _is_hash(left_segment):
    """Проверяет, является ли сегмент домена хэшем или идентификатором."""
    if any(pat.search(left_segment) for pat in _IS_HASH_PATTERNS):
        return True
    # Хэши с дефисами (буквы + цифры)
    if "-" in left_segment and len(re.findall(r"[a-z0-9]", left_segment)) > 15:
        return True
    return False

def normalize_and_detect_dynamic_domain(domain):
    """
    Схлопывает ТОЛЬКО одноразовые поддомены с хэш/ID-метками (hosts не умеет wildcard, а хэшей бесконечно много).
    Обычные (не хэшированные) хосты остаются как есть: в hosts.txt каждый поддомен должен быть перечислен явно,
    иначе pubads.g.doubleclick.net перестанет блокироваться, если в списке остался только doubleclick.net.
      * Хэш-хост под рекламным apex из чёрного списка -> сам apex (stbid.ru, googlesyndication.com).
      * Иначе ведущие хэш-метки отбрасываются, остаётся родительский хост:
        1766...cm.a.mts.ru -> cm.a.mts.ru (раньше схлопывалось до mts.ru, который защищён, и реклама терялась).
    Возвращает (is_dynamic, normalized_domain).
    """
    domain = domain.lower().strip()
    parts = domain.split('.')
    apex = get_apex_domain(domain)
    if not apex:
        return False, domain
    apex_len = len(apex.split('.'))
    if len(parts) <= apex_len:
        return False, domain   # корень: ничего не схлопываем

    # Особый случай Дзена: изолируем только рекламные узлы, остальной dzen.ru защищён
    if apex == "dzen.ru":
        for sub in ["cu.dzen.ru", "ms.dzen.ru"]:
            if sub in domain:
                return True, sub
        return False, domain

    prefix = parts[:len(parts) - apex_len]
    if not any(_is_hash(label) for label in prefix):
        return False, domain   # обычный хост — оставляем явной записью

    # Хэш-хост под рекламным apex: блокируем корень (в adblock.txt это покрывает все поддомены)
    if _in_list(apex, AD_APEX_BLACKLIST) or any(pat.search(apex) for pat in _COMPILED_BLACKLIST_PATTERNS):
        return True, apex

    # Иначе отбрасываем ведущие хэш-метки и оставляем родительский хост
    stripped = list(parts)
    while len(stripped) > apex_len and _is_hash(stripped[0]):
        stripped.pop(0)
    return True, ".".join(stripped)

def sort_domains_by_level(domains):
    """Сортирует по apex-домену, внутри — по уровню вложенности, затем алфавитно."""
    def sort_key(d):
        apex = get_apex_domain(d) or d
        depth = len(d.split(".")) - len(apex.split("."))
        return (apex, depth, d)
    return sorted(domains, key=sort_key)
