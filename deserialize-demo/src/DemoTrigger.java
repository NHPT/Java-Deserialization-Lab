import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serializable;

// 模拟 gadget：反序列化时自动触发 readObject()
public class DemoTrigger implements Serializable {
    private static final long serialVersionUID = 1L;

    private DemoAction action;

    public DemoTrigger(DemoAction action) {
        this.action = action;
    }

    // 反序列化 DemoTrigger 对象时，Java 会自动调用这个 readObject()
    private void readObject(ObjectInputStream in)
            throws IOException, ClassNotFoundException {
        // 先按默认规则恢复字段，包括 action 字段
        in.defaultReadObject();

        // 字段恢复后，继续调用 DemoAction.run()
        if (action != null) {
            action.run();
        }
    }
}