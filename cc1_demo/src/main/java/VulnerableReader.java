import java.io.FileInputStream;
import java.io.ObjectInputStream;

public class VulnerableReader {
    public static void main(String[] args) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(
                new FileInputStream("data/payload.ser"))) {
            in.readObject();  // source：不可信数据进入反序列化入口
        }
    }
}