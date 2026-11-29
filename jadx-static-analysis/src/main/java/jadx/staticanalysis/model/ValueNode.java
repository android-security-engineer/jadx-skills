package jadx.staticanalysis.model;

/**
 * A location in a method that defines or uses a value.
 *
 * <p>identity is jadx's bytecode offset, not a decompiled line: offsets are stable across
 * decompiler settings and re-decompilation, while Java line numbers shift whenever the generator
 * changes its formatting. {@code sourceLine} is carried as an auxiliary hint only.
 *
 * <p>A "register value" is identified by {@code (register number, SSA version)} which is exactly
 * jadx's {@code SSAVar}. Two different assignments to the same register produce distinct nodes —
 * this is the property that makes def-use accurate; collapsing them by register number alone
 * would make every loop body's value appear to flow from everywhere.
 */
public final class ValueNode {

	public enum Kind {
		PARAM,
		THIS,
		CONST,
		REGISTER,
		FIELD,
		ARRAY,
		CALL_RESULT,
		UNKNOWN
	}

	private final Kind kind;
	private final String methodId;
	private final int offset;
	/** SSA identity for register values; null for PARAM/THIS/FIELD/CONST. */
	private final String ssaVar;
	private final Integer register;
	private final Integer version;
	private final String literal;
	private final String fieldId;
	private final String arrayBase;
	private final String callTarget;
	private final Integer paramIndex;
	private final Integer sourceLine;

	private ValueNode(Builder b) {
		this.kind = b.kind;
		this.methodId = b.methodId;
		this.offset = b.offset;
		this.ssaVar = b.ssaVar;
		this.register = b.register;
		this.version = b.version;
		this.literal = b.literal;
		this.fieldId = b.fieldId;
		this.arrayBase = b.arrayBase;
		this.callTarget = b.callTarget;
		this.paramIndex = b.paramIndex;
		this.sourceLine = b.sourceLine;
	}

	public static Builder builder(Kind kind, String methodId, int offset) {
		return new Builder(kind, methodId, offset);
	}

	public static final class Builder {
		private final Kind kind;
		private final String methodId;
		private final int offset;
		private String ssaVar;
		private Integer register;
		private Integer version;
		private String literal;
		private String fieldId;
		private String arrayBase;
		private String callTarget;
		private Integer paramIndex;
		private Integer sourceLine;

		Builder(Kind kind, String methodId, int offset) {
			this.kind = kind;
			this.methodId = methodId;
			this.offset = offset;
		}

		public Builder ssaVar(String v) {
			this.ssaVar = v;
			return this;
		}

		public Builder register(Integer reg, Integer ver) {
			this.register = reg;
			this.version = ver;
			return this;
		}

		public Builder literal(String v) {
			this.literal = v;
			return this;
		}

		public Builder fieldId(String v) {
			this.fieldId = v;
			return this;
		}

		public Builder arrayBase(String v) {
			this.arrayBase = v;
			return this;
		}

		public Builder callTarget(String v) {
			this.callTarget = v;
			return this;
		}

		public Builder paramIndex(Integer v) {
			this.paramIndex = v;
			return this;
		}

		public Builder sourceLine(Integer v) {
			this.sourceLine = v;
			return this;
		}

		public ValueNode build() {
			return new ValueNode(this);
		}
	}

	public Kind kind() {
		return kind;
	}

	public String methodId() {
		return methodId;
	}

	public int offset() {
		return offset;
	}

	public String ssaVar() {
		return ssaVar;
	}

	public Integer register() {
		return register;
	}

	public Integer version() {
		return version;
	}

	public String literal() {
		return literal;
	}

	public String fieldId() {
		return fieldId;
	}

	public String arrayBase() {
		return arrayBase;
	}

	public String callTarget() {
		return callTarget;
	}

	public Integer paramIndex() {
		return paramIndex;
	}

	public Integer sourceLine() {
		return sourceLine;
	}

	/** Stable identity for dedup and for cross-method correlation. */
	public String key() {
		switch (kind) {
			case PARAM:
				return methodId + "#arg" + (paramIndex == null ? "?" : paramIndex);
			case THIS:
				return methodId + "#this";
			case CONST:
				return methodId + "@" + offset + "#const(" + literal + ')';
			case REGISTER:
				// Use sites have no SSA var (a read is not a definition); their offset is the
				// identity that keeps two reads of the same value distinct.
				return ssaVar == null
						? methodId + "@" + offset + "#use(reg" + register + ')'
						: methodId + "#v" + ssaVar;
			case FIELD:
				return methodId + "@" + offset + "#field(" + fieldId + ')';
			case ARRAY:
				return methodId + "@" + offset + "#array(" + arrayBase + ')';
			case CALL_RESULT:
				return methodId + "@" + offset + "#call(" + callTarget + ')';
			default:
				return methodId + "@" + offset + "#unknown";
		}
	}

	public java.util.Map<String, Object> toMap() {
		java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
		m.put("kind", kind.name().toLowerCase(java.util.Locale.ROOT));
		m.put("method", methodId);
		m.put("offset", offset);
		if (ssaVar != null) {
			m.put("ssaVar", ssaVar);
		}
		if (register != null) {
			m.put("register", register);
			m.put("version", version);
		}
		if (literal != null) {
			m.put("literal", literal);
		}
		if (fieldId != null) {
			m.put("field", fieldId);
		}
		if (arrayBase != null) {
			m.put("arrayBase", arrayBase);
		}
		if (callTarget != null) {
			m.put("callTarget", callTarget);
		}
		if (paramIndex != null) {
			m.put("paramIndex", paramIndex);
		}
		if (sourceLine != null && sourceLine != 0) {
			m.put("sourceLine", sourceLine);
		}
		return m;
	}

	@Override
	public String toString() {
		return key();
	}
}
