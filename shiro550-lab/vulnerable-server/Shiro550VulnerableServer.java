import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.apache.shiro.codec.Base64;
import org.apache.shiro.mgt.AbstractRememberMeManager;
import org.apache.shiro.subject.PrincipalCollection;
import org.apache.shiro.subject.SimplePrincipalCollection;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.subject.SubjectContext;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class Shiro550VulnerableServer {
    // 漏洞环境默认端口
    private static final int DEFAULT_PORT = 18080;
    private static final VulnerableRememberMeManager REMEMBER_ME_MANAGER = new VulnerableRememberMeManager();
    // Shiro 1.2.4 的 ClassResolvingObjectInputStream 会通过上下文 ClassLoader 解析反序列化类。
    // 当前 Lab 补这一层，是为了让数组类名（例如 Transformer[]）在新 JDK 环境下也能被正确解析。
    private static class LabClassLoader extends ClassLoader {
        LabClassLoader(ClassLoader parent) {
            super(parent);
        }

        @Override
        public Class<?> loadClass(String name) throws ClassNotFoundException {
            if (name.startsWith("[")) {
                return Class.forName(name, false, getParent());
            }
            return super.loadClass(name);
        }
    }

    // 本地 Lab 只依赖 shiro-core，不引入 shiro-web。
    // Cookie 的 HTTP 读写由下面的 HttpServer 代码完成；序列化、AES 加解密、DefaultSerializer.deserialize()
    // 都复用 Shiro 1.2.4 的真实 rememberMe 实现。
    private static class VulnerableRememberMeManager extends AbstractRememberMeManager {
        @Override
        protected void forgetIdentity(Subject subject) {
            // 本地 Lab 不需要实现真实 Web 场景中的 Cookie 删除逻辑。
        }

        @Override
        public void forgetIdentity(SubjectContext subjectContext) {
            // 本地 Lab 不需要实现真实 Web 场景中的 Cookie 删除逻辑。
        }

        @Override
        protected byte[] getRememberedSerializedIdentity(SubjectContext subjectContext) {
            // 本地 Lab 从 HTTP Header 中直接读取 rememberMe Cookie，不走 Shiro Web 模块。
            return null;
        }

        @Override
        protected void rememberSerializedIdentity(Subject subject, byte[] serialized) {
            // 本地 Lab 在 createRememberMeCookie() 中直接返回 Cookie 值。
        }

        public String createRememberMeCookie(String username) {
            // 正常登录流程：把用户名封装成 PrincipalCollection。
            // Shiro rememberMe 真实保存的就是这类身份信息。
            PrincipalCollection principals = new SimplePrincipalCollection(username, "labRealm");
            // convertPrincipalsToBytes() 内部会执行 serialize(principals) -> encrypt(bytes)。
            byte[] encrypted = convertPrincipalsToBytes(principals);
            // Cookie 中只能安全放字符串，所以把加密后的字节再做 Base64 编码。
            return Base64.encodeToString(encrypted);
        }

        public PrincipalCollection readRememberMeCookie(String rememberMe) {
            Thread currentThread = Thread.currentThread();
            ClassLoader originalClassLoader = currentThread.getContextClassLoader();
            currentThread.setContextClassLoader(new LabClassLoader(Shiro550VulnerableServer.class.getClassLoader()));
            try {
                // 模拟 CookieRememberMeManager.getRememberedSerializedIdentity() 中的 Base64.decode(base64)。
                byte[] encrypted = Base64.decode(rememberMe);
                // 漏洞触发关键点：
                // convertBytesToPrincipals() 内部会执行 decrypt(bytes) -> deserialize(bytes) -> readObject()。
                return convertBytesToPrincipals(encrypted, (SubjectContext) null);
            } finally {
                currentThread.setContextClassLoader(originalClassLoader);
            }
        }
    }

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
        Thread currentThread = Thread.currentThread();
        currentThread.setContextClassLoader(new LabClassLoader(currentThread.getContextClassLoader()));

        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/", new LoginHandler());
        server.createContext("/login", new LoginHandler());
        server.createContext("/dashboard", new DashboardHandler());
        server.setExecutor(null);
        server.start();

        System.out.println("Shiro 550 漏洞环境已启动：http://127.0.0.1:" + port + "/");
        System.out.println("测试账号：admin / 123456");
        System.out.println("攻击验证：COOKIE=$(java -cp 'attacker/out:lib/*' Shiro550AttackBuilder)");
        System.out.println("          curl -i -H \"Cookie: rememberMe=$COOKIE\" http://127.0.0.1:" + port + "/");
    }

    private static class LoginHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                handleLogin(exchange);
                return;
            }

            RememberMeResult result = readRememberMe(exchange);
            if (result.principal != null) {
                renderPage(exchange, 200, dashboardHtml(result.principal, true), null);
                return;
            }
            renderPage(exchange, 200, loginHtml(result.message), result.deleteRememberMe ? deleteRememberMeCookie() : null);
        }
    }

    private static class DashboardHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            RememberMeResult result = readRememberMe(exchange);
            if (result.principal != null) {
                renderPage(exchange, 200, dashboardHtml(result.principal, true), null);
                return;
            }
            renderPage(exchange, 200, dashboardHtml("admin", false), result.deleteRememberMe ? deleteRememberMeCookie() : null);
        }
    }

    private static void handleLogin(HttpExchange exchange) throws IOException {
        // 处理登录表单：username=admin&password=123456&rememberMe=true
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        Map<String, String> form = parseForm(body);
        String username = form.getOrDefault("username", "");
        String password = form.getOrDefault("password", "");
        boolean rememberMe = form.containsKey("rememberMe");

        if (!"admin".equals(username) || !"123456".equals(password)) {
            renderPage(exchange, 401, loginHtml("用户名或密码错误"), null);
            return;
        }

        // 只有用户勾选 "记住我" 时才返回 rememberMe Cookie。
        String setCookie = rememberMe ? rememberMeCookie(REMEMBER_ME_MANAGER.createRememberMeCookie(username)) : null;
        renderPage(exchange, 200, dashboardHtml(username, rememberMe), setCookie);
    }

    private static RememberMeResult readRememberMe(HttpExchange exchange) {
        // 每次访问登录页或控制台，都先尝试从请求 Cookie 中恢复 rememberMe 身份。
        // 这对应真实 Shiro Web 应用在请求进入时恢复 Subject 的过程。
        String rememberMe = getCookie(exchange, "rememberMe");
        if (rememberMe == null || rememberMe.isEmpty() || "deleteMe".equals(rememberMe)) {
            return RememberMeResult.empty();
        }

        try {
            // 如果 Cookie 是攻击者构造的恶意 rememberMe，这里会进入 Shiro 的解密和反序列化流程。
            PrincipalCollection principals = REMEMBER_ME_MANAGER.readRememberMeCookie(rememberMe);
            return RememberMeResult.success(String.valueOf(principals.getPrimaryPrincipal()));
        } catch (Exception e) {
            // Shiro 真实环境中 rememberMe 解析失败时也会清理 Cookie。
            // 对攻击 payload 来说，命令可能已经在 readObject() 过程中触发，后续类型转换失败是正常现象。
            System.out.println("rememberMe Cookie 解析失败：" + e.getClass().getName());
            if (e.getCause() != null) {
                System.out.println("异常原因：" + e.getCause().getClass().getName() + ": " + e.getCause().getMessage());
            }
            return RememberMeResult.failure("rememberMe Cookie 无效，服务端已返回 rememberMe=deleteMe");
        }
    }

    private static String getCookie(HttpExchange exchange, String name) {
        List<String> cookies = exchange.getRequestHeaders().get("Cookie");
        if (cookies == null) {
            return null;
        }
        for (String cookieHeader : cookies) {
            String[] parts = cookieHeader.split(";");
            for (String part : parts) {
                String[] pair = part.trim().split("=", 2);
                if (pair.length == 2 && name.equals(pair[0])) {
                    return pair[1];
                }
            }
        }
        return null;
    }

    private static Map<String, String> parseForm(String body) throws IOException {
        Map<String, String> form = new HashMap<>();
        if (body == null || body.isEmpty()) {
            return form;
        }
        String[] pairs = body.split("&");
        for (String pair : pairs) {
            String[] keyValue = pair.split("=", 2);
            String key = URLDecoder.decode(keyValue[0], StandardCharsets.UTF_8);
            String value = keyValue.length == 2 ? URLDecoder.decode(keyValue[1], StandardCharsets.UTF_8) : "";
            form.put(key, value);
        }
        return form;
    }

    private static void renderPage(HttpExchange exchange, int status, String html, String setCookie) throws IOException {
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        Headers headers = exchange.getResponseHeaders();
        headers.set("Content-Type", "text/html; charset=UTF-8");
        if (setCookie != null) {
            headers.add("Set-Cookie", setCookie);
        }
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream outputStream = exchange.getResponseBody()) {
            outputStream.write(bytes);
        }
    }

    private static String rememberMeCookie(String value) {
        // 正常登录成功后返回的 rememberMe Cookie。
        return "rememberMe=" + value + "; Path=/; HttpOnly; Max-Age=31536000";
    }

    private static String deleteRememberMeCookie() {
        // rememberMe 解析失败时返回 deleteMe，便于观察 Shiro 指纹。
        return "rememberMe=deleteMe; Path=/; HttpOnly; Max-Age=0";
    }

    private static String loginHtml(String message) {
        String alert = message == null ? "" : "<div class=\"alert\">" + escapeHtml(message) + "</div>";
        return page("登录",
                "<main class=\"login-shell\">" +
                        "<section class=\"brand-panel\">" +
                        "<div class=\"brand-mark\">S</div>" +
                        "<h1>Shiro Lab</h1>" +
                        "<p>模拟一个启用了 rememberMe 的后台登录入口。</p>" +
                        "<div class=\"feature\">Apache Shiro 1.2.4</div>" +
                        "<div class=\"feature\">rememberMe Cookie</div>" +
                        "<div class=\"feature\">Default AES Key</div>" +
                        "</section>" +
                        "<section class=\"login-card\">" +
                        "<h2>账号登录</h2>" +
                        "<p class=\"subtitle\">使用测试账号进入管理后台</p>" +
                        alert +
                        "<form method=\"post\" action=\"/login\">" +
                        "<label>用户名</label>" +
                        "<input name=\"username\" value=\"admin\" autocomplete=\"username\">" +
                        "<label>密码</label>" +
                        "<input name=\"password\" type=\"password\" value=\"123456\" autocomplete=\"current-password\">" +
                        "<label class=\"remember\"><input type=\"checkbox\" name=\"rememberMe\" value=\"true\"> <span>记住我</span></label>" +
                        "<button type=\"submit\">登录</button>" +
                        "</form>" +
                        "<p class=\"hint\">测试账号：admin / 123456</p>" +
                        "</section>" +
                        "</main>");
    }

    private static String dashboardHtml(String username, boolean fromRememberMe) {
        String source = fromRememberMe ? "rememberMe Cookie" : "账号密码登录";
        return page("控制台",
                "<main class=\"dashboard\">" +
                        "<section class=\"dashboard-card\">" +
                        "<div class=\"success-icon\">✓</div>" +
                        "<h1>登录成功</h1>" +
                        "<p>当前用户：<strong>" + escapeHtml(username) + "</strong></p>" +
                        "<p>身份来源：<strong>" + source + "</strong></p>" +
                        "<a href=\"/\" class=\"link-button\">返回登录页</a>" +
                        "</section>" +
                        "</main>");
    }

    private static String page(String title, String body) {
        return "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"UTF-8\">" +
                "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">" +
                "<title>" + title + " - Shiro Lab</title>" +
                "<style>" +
                "*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:linear-gradient(135deg,#0f172a,#1e3a8a 45%,#2563eb);color:#0f172a}" +
                ".login-shell{min-height:100vh;display:grid;grid-template-columns:1.05fr .95fr;align-items:center;gap:48px;padding:56px;max-width:1120px;margin:0 auto}" +
                ".brand-panel{color:white}.brand-mark{width:64px;height:64px;border-radius:18px;background:rgba(255,255,255,.18);display:flex;align-items:center;justify-content:center;font-size:34px;font-weight:800;margin-bottom:24px;border:1px solid rgba(255,255,255,.28)}" +
                ".brand-panel h1{font-size:52px;margin:0 0 16px}.brand-panel p{font-size:18px;line-height:1.7;color:#dbeafe;margin-bottom:28px}.feature{display:inline-block;margin:0 10px 10px 0;padding:10px 14px;border-radius:999px;background:rgba(255,255,255,.14);color:#eff6ff;border:1px solid rgba(255,255,255,.22)}" +
                ".login-card{background:rgba(255,255,255,.96);border-radius:28px;padding:40px;box-shadow:0 30px 80px rgba(15,23,42,.35)}.login-card h2{font-size:30px;margin:0 0 8px}.subtitle{margin:0 0 28px;color:#64748b}" +
                "label{display:block;margin:18px 0 8px;font-weight:700;color:#334155}input[type=text],input[name=username],input[type=password]{width:100%;border:1px solid #cbd5e1;border-radius:14px;padding:14px 16px;font-size:16px;outline:none;background:#f8fafc}input:focus{border-color:#2563eb;box-shadow:0 0 0 4px rgba(37,99,235,.12)}" +
                ".remember{display:flex;align-items:center;gap:10px;margin:18px 0;color:#475569}.remember input{width:18px;height:18px}button,.link-button{width:100%;display:inline-block;text-align:center;border:0;border-radius:14px;padding:14px 18px;background:#2563eb;color:white;font-size:16px;font-weight:800;text-decoration:none;cursor:pointer;box-shadow:0 12px 28px rgba(37,99,235,.28)}" +
                ".hint{margin-top:18px;color:#64748b;font-size:14px}.alert{padding:12px 14px;background:#fee2e2;color:#991b1b;border-radius:12px;margin-bottom:18px;border:1px solid #fecaca}.dashboard{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:40px}.dashboard-card{background:white;border-radius:28px;padding:44px;min-width:420px;text-align:center;box-shadow:0 30px 80px rgba(15,23,42,.35)}.success-icon{width:72px;height:72px;margin:0 auto 18px;border-radius:50%;background:#dcfce7;color:#15803d;display:flex;align-items:center;justify-content:center;font-size:36px;font-weight:900}.dashboard-card h1{margin:0 0 18px}.dashboard-card p{color:#475569;font-size:17px}" +
                "@media(max-width:820px){.login-shell{grid-template-columns:1fr;padding:24px}.brand-panel h1{font-size:40px}.login-card{padding:28px}.dashboard-card{min-width:0;width:100%}}" +
                "</style></head><body>" + body + "</body></html>";
    }

    private static String escapeHtml(String value) {
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }

    private static class RememberMeResult {
        private final String principal;
        private final String message;
        private final boolean deleteRememberMe;

        private RememberMeResult(String principal, String message, boolean deleteRememberMe) {
            this.principal = principal;
            this.message = message;
            this.deleteRememberMe = deleteRememberMe;
        }

        static RememberMeResult empty() {
            return new RememberMeResult(null, null, false);
        }

        static RememberMeResult success(String principal) {
            return new RememberMeResult(principal, null, false);
        }

        static RememberMeResult failure(String message) {
            return new RememberMeResult(null, message, true);
        }
    }
}
