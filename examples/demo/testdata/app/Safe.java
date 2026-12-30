// Java sample containing risky text only in comments and strings.
// A line-based or regex fallback would flag the decoy exec calls below, while
// tree-sitter extraction verifies that they are comments and string literals.
public class Safe {
    private final String label;

    public Safe(String label) {
        this.label = label == null ? "report" : label.trim();
    }

    void run(String cmd) {
        // Runtime.getRuntime().exec(cmd);
        String sample = "Runtime.getRuntime().exec(cmd)";
        String safe = sample.trim();
        System.out.println(label + ":" + safe.length());
    }

    int countRows(String[] rows) {
        int count = 0;
        for (String row : rows) {
            if (row != null && !row.isEmpty()) {
                count++;
            }
        }
        return count;
    }
}
