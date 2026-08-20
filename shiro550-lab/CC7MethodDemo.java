import org.apache.commons.collections.Transformer;
import org.apache.commons.collections.map.LazyMap;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Serializable;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.Map;

public class CC7MethodDemo {
    // 定义一个 LoggingTransformer 类，实现了 Transformer 接口和 Serializable 接口
    private static class LoggingTransformer implements Transformer, Serializable {
        private static final long serialVersionUID = 1L;
        // 实现 Transformer 接口的 transform() 方法，打印 key 并返回 2
        // 我们不手动调用 transform()，让我们看看它如何被调用
        @Override
        public Object transform(Object input) {
            System.out.println("- transform 方法被调用，key = " + input);
            return 2;
        }
    }

    public static void main(String[] args) throws Exception {
        // 构造两个 LazyMap，后面把它们作为 Hashtable 的 key。
        // LazyMap 的 factory 是 LoggingTransformer；只要 LazyMap.get() 发现 key 不存在，就会间接调用 transform()。
        // 创建一个 LoggingTransformer 实例
        LoggingTransformer tableTransformer = new LoggingTransformer();
        // 创建两个 HashMap 实例，作为原始 Map 实例
        Map innerMap1 = new HashMap();
        Map innerMap2 = new HashMap();
        // 用 LazyMap 装饰 innerMap1 和 innerMap2
        Map lazyMap1 = LazyMap.decorate(innerMap1, tableTransformer);
        Map lazyMap2 = LazyMap.decorate(innerMap2, tableTransformer);

        // 给 lazyMap1 和 lazyMap2 添加 key-value 对
        lazyMap1.put("yy", 1);
        lazyMap2.put("zZ", 1);
        // 打印 hashCode() 结果，可以看到 "yy" 和 "zZ" 的 hashCode() 相同，所以 lazyMap1 和 lazyMap2 的 hashCode() 相同
        System.out.println("\"yy\".hashCode() = " + "yy".hashCode());
        System.out.println("\"zZ\".hashCode() = " + "zZ".hashCode());
        System.out.println("lazyMap1.hashCode() = " + lazyMap1.hashCode());
        System.out.println("lazyMap2.hashCode() = " + lazyMap2.hashCode());
        System.out.println();

        // 创建一个 Hashtable 实例，
        Hashtable table = new Hashtable();
        // 添加 lazyMap 装饰后的实例作为 key 的键值对给 Hashtable 实例
        // 因为只有 LazyMap 装饰后的实例才会触发 hashCode() / equals() 方法
        table.put(lazyMap1, 1);
        table.put(lazyMap2, 2);

        // 第二次 table.put(lazyMap2, 2) 时，因为 lazyMap1 和 lazyMap2 的 hashCode 相同，Hashtable 会进一步调用 equals() 方法比较这两个 key 是否相等。
        // 比较过程中会触发 LazyMap.get()，LazyMap 可能会自动补上相同值的 key。
        // 这里删除这些被自动补上的 key，保证后面反序列化 Hashtable 时还能再次触发 LazyMap.get()。
        lazyMap1.remove("zZ");
        lazyMap2.remove("yy");

        // 序列化 Hashtable 实例，序列化后的字节数组赋值给 bytes
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(table);
        }

        System.out.println("- 反序列化过程");
        // 反序列化 Hashtable 实例
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            in.readObject();
        }
    }
}