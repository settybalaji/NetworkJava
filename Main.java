import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.*;
import java.nio.file.*;
import java.time.LocalDateTime;
import java.util.*;
import java.util.List;

public class Main extends JFrame {
    private final DefaultTableModel model = new DefaultTableModel(
        new String[]{"Timestamp", "Source IP", "Destination IP", "Port", "Protocol", "Status", "Detection"}, 0
    ) {
        @Override public boolean isCellEditable(int row, int column) { return false; }
    };
    private final JTable table = new JTable(model);
    private final JTextArea alerts = new JTextArea();
    private final JLabel totalLabel = new JLabel("Total records: 0");
    private final JLabel suspiciousLabel = new JLabel("Suspicious records: 0");
    private final JLabel failedLabel = new JLabel("Failed connections: 0");
    private List<String[]> currentRows = new ArrayList<>();
    private List<String> currentAlerts = new ArrayList<>();

    public Main() {
        super("Network Intrusion Detection System");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1050, 680);
        setLocationRelativeTo(null);
        setLayout(new BorderLayout(10, 10));

        JLabel heading = new JLabel("NETWORK INTRUSION DETECTION SYSTEM", SwingConstants.CENTER);
        heading.setFont(new Font("SansSerif", Font.BOLD, 22));
        heading.setBorder(BorderFactory.createEmptyBorder(15, 10, 5, 10));
        add(heading, BorderLayout.NORTH);

        JPanel stats = new JPanel(new GridLayout(1, 3, 10, 10));
        stats.setBorder(BorderFactory.createEmptyBorder(5, 12, 5, 12));
        for (JLabel label : new JLabel[]{totalLabel, suspiciousLabel, failedLabel}) {
            label.setFont(new Font("SansSerif", Font.BOLD, 15));
            label.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(190, 190, 190)),
                BorderFactory.createEmptyBorder(12, 12, 12, 12)));
            stats.add(label);
        }

        JPanel center = new JPanel(new BorderLayout(8, 8));
        center.add(stats, BorderLayout.NORTH);
        table.setAutoCreateRowSorter(true);
        center.add(new JScrollPane(table), BorderLayout.CENTER);

        alerts.setEditable(false);
        alerts.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        alerts.setRows(7);
        JPanel alertPanel = new JPanel(new BorderLayout());
        alertPanel.setBorder(BorderFactory.createTitledBorder("Security alerts"));
        alertPanel.add(new JScrollPane(alerts), BorderLayout.CENTER);
        center.add(alertPanel, BorderLayout.SOUTH);
        add(center, BorderLayout.CENTER);

        JButton loadButton = new JButton("Load CSV");
        JButton sampleButton = new JButton("Load sample data");
        JButton exportButton = new JButton("Export alerts");
        JButton rescanButton = new JButton("Analyze again");
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.CENTER, 12, 10));
        buttons.add(sampleButton);
        buttons.add(loadButton);
        buttons.add(rescanButton);
        buttons.add(exportButton);
        add(buttons, BorderLayout.SOUTH);

        sampleButton.addActionListener(e -> loadFile(Paths.get("traffic.csv")));
        loadButton.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                loadFile(chooser.getSelectedFile().toPath());
            }
        });
        rescanButton.addActionListener(e -> analyze(currentRows));
        exportButton.addActionListener(e -> exportAlerts());

        loadFile(Paths.get("traffic.csv"));
    }

    private void loadFile(Path path) {
        if (!Files.exists(path)) {
            JOptionPane.showMessageDialog(this,
                "Could not find " + path.toAbsolutePath() + "\nPlace traffic.csv beside Main.java / in the project folder.",
                "File not found", JOptionPane.WARNING_MESSAGE);
            return;
        }
        List<String[]> rows = new ArrayList<>();
        try (BufferedReader reader = Files.newBufferedReader(path)) {
            String line;
            boolean first = true;
            while ((line = reader.readLine()) != null) {
                if (first) { first = false; continue; } // Skip CSV header
                if (line.trim().isEmpty()) continue;
                String[] fields = line.split(",", -1);
                if (fields.length < 6) continue;
                rows.add(Arrays.copyOf(fields, 6));
            }
            currentRows = rows;
            analyze(rows);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Unable to read file: " + ex.getMessage(),
                "Read error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void analyze(List<String[]> rows) {
        model.setRowCount(0);
        currentAlerts = new ArrayList<>();
        Map<String, Set<String>> portsBySource = new HashMap<>();
        Map<String, Integer> failedBySource = new HashMap<>();

        for (String[] row : rows) {
            String source = row[1].trim();
            String port = row[3].trim();
            String status = row[5].trim();
            portsBySource.computeIfAbsent(source, k -> new HashSet<>()).add(port);
            if (status.equalsIgnoreCase("FAILED") || status.equalsIgnoreCase("BLOCKED")) {
                failedBySource.merge(source, 1, Integer::sum);
            }
        }

        int suspiciousCount = 0;
        int failedCount = 0;
        for (String[] row : rows) {
            String source = row[1].trim();
            String detection = "Normal";
            int failed = failedBySource.getOrDefault(source, 0);
            int uniquePorts = portsBySource.getOrDefault(source, Collections.emptySet()).size();

            if (uniquePorts >= 4) {
                detection = "Possible port scan";
            } else if (failed >= 3) {
                detection = "Repeated failed connections";
            }

            if (detection.equals("Normal") &&
                (row[5].equalsIgnoreCase("FAILED") || row[5].equalsIgnoreCase("BLOCKED"))) {
                detection = "Failed connection";
            }

            if (!detection.equals("Normal")) {
                suspiciousCount++;
                String message = "[" + detection.toUpperCase() + "] Source " + source
                    + " | destination " + row[2] + " | port " + row[3]
                    + " | time " + row[0];
                if (!currentAlerts.contains(message)) currentAlerts.add(message);
            }
            if (row[5].equalsIgnoreCase("FAILED") || row[5].equalsIgnoreCase("BLOCKED")) failedCount++;

            model.addRow(new Object[]{row[0], source, row[2], row[3], row[4], row[5], detection});
        }

        totalLabel.setText("Total records: " + rows.size());
        suspiciousLabel.setText("Suspicious records: " + suspiciousCount);
        failedLabel.setText("Failed connections: " + failedCount);

        if (currentAlerts.isEmpty()) {
            alerts.setText("No suspicious activity detected in this dataset.");
        } else {
            alerts.setText(String.join("\n", currentAlerts));
        }
    }

    private void exportAlerts() {
        if (currentAlerts.isEmpty()) {
            JOptionPane.showMessageDialog(this, "There are no alerts to export.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("security_alerts.txt"));
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                Files.write(chooser.getSelectedFile().toPath(), currentAlerts);
                JOptionPane.showMessageDialog(this, "Alerts exported successfully.");
            } catch (IOException ex) {
                JOptionPane.showMessageDialog(this, "Export failed: " + ex.getMessage(),
                    "Export error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new Main().setVisible(true));
    }
}
