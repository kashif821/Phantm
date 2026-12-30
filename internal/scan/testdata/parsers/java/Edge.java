import java.io.ObjectInputStream;
import java.sql.Statement;
import javax.crypto.Cipher;
import java.io.*;
import static java.lang.Runtime.*;

class Edge {
    void run(Statement stmt, Unknown unknown, String cmd, Path path) throws Exception {
        Runtime.getRuntime().exec(cmd);
        new ProcessBuilder("sh", "-c", cmd).start();
        new ObjectInputStream(System.in).readObject();
        stmt.executeQuery(cmd);
        unknown.executeQuery(cmd);
        Cipher.getInstance("DES/ECB/PKCS5Padding");
        File f = new File(cmd);
        f.delete();
        Files.delete(path);
        getRuntime().exec(cmd);
        unknownMethod(cmd);
    }
}
