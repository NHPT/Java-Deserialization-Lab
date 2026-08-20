import java.io.FileInputStream;
import java.io.ObjectInputStream;

// 模拟存在风险的业务代码：从文件读取外部序列化数据并直接反序列化
public class VulnerableReader {
    public static void main(String[] args) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(
                new FileInputStream("data/payload.ser"))) {
            // source：外部数据进入 readObject()
            in.readObject();
        }
    }
}