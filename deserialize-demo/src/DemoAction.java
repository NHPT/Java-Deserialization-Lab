import java.io.Serializable;

// 模拟 sink：最终被触发的方法在这里
public class DemoAction implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String message;

    // 构造函数，用于初始化 message 字段
    public DemoAction(String message) {
        this.message = message;
    }

    // 模拟危险操作，例如写文件、发请求等。这里为了安全，只打印日志
    public void run() {
        System.out.println("DemoAction.run 被触发：" + message);
    }
}