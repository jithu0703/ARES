package com.ares.report;

/** Where an incident stands, as reported. Declaration order is the precedence used to derive it. */
public enum FinalStatus {
    FALSE_POSITIVE("False positive - response rolled back"),
    ATTENTION_REQUIRED("Attention required - an action or its rollback failed"),
    AWAITING_APPROVAL("Awaiting operator approval of a response action"),
    CONTAINED("Contained - response actions in effect"),
    ROLLED_BACK("Response rolled back"),
    OPEN("Open - no response taken yet"),
    CLOSED("Closed - no response taken");

    private final String label;

    FinalStatus(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
