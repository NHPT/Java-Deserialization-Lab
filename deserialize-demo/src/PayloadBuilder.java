import java.io.FileOutputStream;
import java.io.ObjectOutputStream;

// 构造对象图并生成 data/payload.ser
public class PayloadBuilder {
    public static void main(String[] args) throws Exception {
        DemoAction action = new DemoAction("反序列化链路触发成功");
        DemoTrigger trigger = new DemoTrigger(action);

        // 序列化 DemoTrigger 对象到文件
        try (ObjectOutputStream out = new ObjectOutputStream(
                new FileOutputStream("data/payload.ser"))) {
            out.writeObject(trigger);
        }
    }
}