package com.ares.detection.rule;

import com.ares.event.NormalizationService.NormalizedEvent;

import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A single predicate over one field of a normalized event.
 *
 * <p>The field name resolves against the event's top-level properties ({@code type}, {@code source},
 * {@code severity}, {@code rawData}, {@code timestamp}) first, then its attributes map.
 * A missing field fails every operator except {@code ne} (not-equal) and {@code exists = false}.
 */
public final class Condition {

    private static final Logger logger = LoggerFactory.getLogger(Condition.class);

    /** Longest text a regex condition looks at; event text is attacker-controlled and may be arbitrarily long. */
    static final int REGEX_MAX_INPUT = 8192;
    /** Character reads one regex match may spend; a pattern that backtracks past this is treated as not matching. */
    static final int REGEX_MAX_STEPS = 2_000_000;

    public enum Op {
        EQ, NE, CONTAINS, REGEX, GT, GTE, LT, LTE, IN, EXISTS;

        static Op parse(String label) {
            try {
                return valueOf(label.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("unknown operator '" + label + "'");
            }
        }
    }

    private final String field;
    private final Op op;
    private final Object value;
    private final Pattern pattern;
    private final double number;

    public Condition(String field, Op op, Object value) {
        this.field = Objects.requireNonNull(field, "field");
        this.op = Objects.requireNonNull(op, "op");
        this.value = value;
        if (op != Op.EXISTS && value == null) {
            throw new IllegalArgumentException("operator " + op + " requires a value");
        }
        if (op == Op.IN && !(value instanceof List)) {
            throw new IllegalArgumentException("operator IN requires a list value");
        }
        this.pattern = op == Op.REGEX ? Pattern.compile(String.valueOf(value), Pattern.CASE_INSENSITIVE) : null;
        boolean numeric = op == Op.GT || op == Op.GTE || op == Op.LT || op == Op.LTE;
        this.number = numeric ? parseNumber(value) : Double.NaN;
        if (numeric && Double.isNaN(number)) {
            throw new IllegalArgumentException("operator " + op + " requires a numeric value, got: " + value);
        }
    }

    public String field() {
        return field;
    }

    public boolean matches(NormalizedEvent event) {
        Object actual = resolve(event, field);
        if (op == Op.EXISTS) {
            boolean wanted = value == null || Boolean.parseBoolean(String.valueOf(value));
            return (actual != null) == wanted;
        }
        if (actual == null) {
            return op == Op.NE;
        }
        switch (op) {
            case EQ:
                return looselyEqual(actual, value);
            case NE:
                return !looselyEqual(actual, value);
            case CONTAINS:
                return actual.toString().toLowerCase(Locale.ROOT)
                        .contains(String.valueOf(value).toLowerCase(Locale.ROOT));
            case REGEX:
                return regexFinds(actual.toString());
            case IN:
                for (Object candidate : (List<?>) value) {
                    if (looselyEqual(actual, candidate)) {
                        return true;
                    }
                }
                return false;
            default:
                double n = parseNumber(actual);
                if (Double.isNaN(n)) {
                    return false;
                }
                switch (op) {
                    case GT:
                        return n > number;
                    case GTE:
                        return n >= number;
                    case LT:
                        return n < number;
                    default:
                        return n <= number;
                }
        }
    }

    /**
     * Matches with a work budget so that event text crafted against a backtracking-prone pattern (ReDoS) cannot
     * stall the detection thread: past the budget the condition simply does not match.
     */
    private boolean regexFinds(String text) {
        CharSequence input = new BudgetedText(text.length() > REGEX_MAX_INPUT ? text.substring(0, REGEX_MAX_INPUT)
                : text, REGEX_MAX_STEPS);
        try {
            return pattern.matcher(input).find();
        } catch (BudgetExceeded e) {
            logger.warn("Regex /{}/ gave up on a {}-character value of field '{}' (work budget exceeded)", pattern,
                    text.length(), field);
            return false;
        }
    }

    private static final class BudgetExceeded extends RuntimeException {
        BudgetExceeded() {
            super(null, null, false, false);
        }
    }

    /** A CharSequence that counts reads and throws when the budget is spent. */
    private static final class BudgetedText implements CharSequence {
        private final CharSequence text;
        private int remaining;

        BudgetedText(CharSequence text, int budget) {
            this.text = text;
            this.remaining = budget;
        }

        @Override
        public int length() {
            return text.length();
        }

        @Override
        public char charAt(int index) {
            if (--remaining < 0) {
                throw new BudgetExceeded();
            }
            return text.charAt(index);
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            BudgetedText sub = new BudgetedText(text.subSequence(start, end), 0);
            sub.remaining = remaining; // best effort: sub-sequences share the starting budget
            return sub;
        }

        @Override
        public String toString() {
            return text.toString();
        }
    }

    /** Resolves a field name against an event; {@code null} when absent. */
    public static Object resolve(NormalizedEvent event, String field) {
        switch (field) {
            case "type":
                return event.getType();
            case "source":
                return event.getSource();
            case "severity":
                return event.getSeverity();
            case "rawData":
                return event.getRawData();
            case "timestamp":
                return event.getTimestamp();
            default:
                return event.getAttributes().get(field);
        }
    }

    /** Numeric comparison when both sides parse as numbers, case-insensitive text comparison otherwise. */
    private static boolean looselyEqual(Object a, Object b) {
        double x = parseNumber(a);
        double y = parseNumber(b);
        if (!Double.isNaN(x) && !Double.isNaN(y)) {
            return x == y;
        }
        return String.valueOf(a).equalsIgnoreCase(String.valueOf(b));
    }

    private static double parseNumber(Object o) {
        if (o instanceof Number) {
            return ((Number) o).doubleValue();
        }
        if (o == null) {
            return Double.NaN;
        }
        try {
            return Double.parseDouble(o.toString().trim());
        } catch (NumberFormatException e) {
            return Double.NaN;
        }
    }

    @Override
    public String toString() {
        return field + " " + op.name().toLowerCase(Locale.ROOT) + (value == null ? "" : " " + value);
    }
}
