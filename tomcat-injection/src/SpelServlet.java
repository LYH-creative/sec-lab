/*
 * SecLab · Tomcat 注入靶场 — L5 SpEL 表达式注入
 *
 * SpEL (Spring Expression Language) 本身是功能强大的表达式引擎，
 * 支持 T(全限定类名) 引用任意类、调用静态方法和构造器。
 * 当表达式字符串来自用户输入又直接 getValue() 时，就变成 RCE。
 *
 * 这里模拟一个常见场景：报表/模板里允许用户输入动态表达式做计算，
 * 后端用 SpelExpressionParser 解析。攻击者用 T(java.lang.Runtime)
 * 逃脱"只做算术"的预期边界。
 */

import java.io.IOException;
import java.io.PrintWriter;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class SpelServlet extends HttpServlet {

    private final ExpressionParser parser = new SpelExpressionParser();

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        doGet(req, resp);
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        resp.setContentType("text/plain; charset=UTF-8");
        PrintWriter out = resp.getWriter();

        String expr = req.getParameter("expr");
        if (expr == null) {
            out.println("L5 · SpEL 表达式注入 (spring-expression 5.3.30)");
            out.println("POST /spel  expr=<表达式>");
            out.println("正常用法：expr=1+2*3");
            out.println("逃逸用法：expr=T(java.lang.Runtime).getRuntime().exec('...')");
            return;
        }

        out.println("expr = " + expr);
        try {
            Expression e = parser.parseExpression(expr);
            Object val = e.getValue();
            out.println("result = " + val);
        } catch (Throwable t) {
            out.println("EX: " + t.getMessage());
        }
    }

    /*
     * 修复对照：
     *   SpEL 绝不应该解析用户可控字符串。若确实要支持表达式，
     *   必须用 SimpleEvaluationContext（只开放属性读取，禁 T() 和方法调用）：
     *
     *     EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
     *     parser.parseExpression(expr).getValue(ctx);   // T() 会直接被拒
     *
     *   默认的 StandardEvaluationContext 是"全能力"，等价于把 JVM 交给用户。
     */
}
