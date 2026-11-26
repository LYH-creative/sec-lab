/* 调试用：把 lookup 返回的 Reference 内部字段直接打出来，确认 LDAP 属性是否真的解码成功 */
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.Reference;

public class DebugRef {
    public static void main(String[] args) throws Exception {
        Context ctx = new InitialContext();
        Object obj = ctx.lookup(args[0]);
        System.out.println("对象类型: " + obj.getClass().getName());
        if (obj instanceof Reference) {
            Reference ref = (Reference) obj;
            System.out.println("className      = " + ref.getClassName());
            System.out.println("factoryName    = " + ref.getFactoryClassName());
            System.out.println("factoryLocation= " + ref.getFactoryClassLocation());
            System.out.println("addresses      = " + ref.getAll());
        }
    }
}
