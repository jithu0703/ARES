package com.ares.dashboard.ui;

import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;

import java.util.List;
import java.util.Objects;
import java.util.function.Function;

/** Small helpers for the read-only tables built from {@code TableModels} rows. */
final class Tables {

    private Tables() {
    }

    static <R> TableView<R> table(String emptyText) {
        TableView<R> t = new TableView<>();
        t.setPlaceholder(new Label(emptyText));
        t.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
        return t;
    }

    /** A plain text column. */
    static <R> TableColumn<R, String> column(String title, Function<R, ?> value, double prefWidth) {
        TableColumn<R, String> c = new TableColumn<>(title);
        c.setCellValueFactory(f -> new ReadOnlyObjectWrapper<>(Objects.toString(value.apply(f.getValue()), "")));
        c.setPrefWidth(prefWidth);
        return c;
    }

    /** A bold column whose text colour ({@code #rrggbb}) is chosen per row. */
    static <R> TableColumn<R, R> coloured(String title, Function<R, ?> value, Function<R, String> colour,
                                          double prefWidth) {
        TableColumn<R, R> c = new TableColumn<>(title);
        c.setCellValueFactory(f -> new ReadOnlyObjectWrapper<>(f.getValue()));
        c.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(R row, boolean empty) {
                super.updateItem(row, empty);
                if (empty || row == null) {
                    setText(null);
                    setStyle("");
                } else {
                    setText(Objects.toString(value.apply(row), ""));
                    setStyle("-fx-text-fill: " + colour.apply(row) + "; -fx-font-weight: bold;");
                }
            }
        });
        c.setComparator((a, b) -> Objects.toString(value.apply(a), "").compareTo(Objects.toString(value.apply(b), "")));
        c.setPrefWidth(prefWidth);
        return c;
    }

    /** Replaces the rows, keeping the selection on the row with the same key if it is still there. */
    static <R> void replace(TableView<R> table, List<R> rows, Function<R, ?> key) {
        R selected = table.getSelectionModel().getSelectedItem();
        Object selectedKey = selected == null ? null : key.apply(selected);
        table.getItems().setAll(rows);
        if (table.getSortOrder().size() > 0) {
            table.sort();
        }
        if (selectedKey != null) {
            for (R r : table.getItems()) {
                if (selectedKey.equals(key.apply(r))) {
                    table.getSelectionModel().select(r);
                    break;
                }
            }
        }
    }
}
