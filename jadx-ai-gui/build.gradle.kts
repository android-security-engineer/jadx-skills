plugins {
	id("jadx-library")
	id("com.gradleup.shadow") version "8.3.8"
	jacoco
}

// jadx-ai-gui is a faithful port of zinja-coder/jadx-ai-mcp (Apache 2.0) adapted into
// this monorepo. It is a JADX GUI plugin: an embedded Javalin HTTP server exposing the
// live decompiler/GUI state. Javalin 6.7 requires Java 17 at runtime, so this single
// module overrides the repo-wide Java 11 target (the build/CI JVM is 21).

dependencies {
	// Compile against the GUI + core source modules instead of the external jadx-all jar.
	compileOnly(project(":jadx-gui"))
	compileOnly(project(":jadx-gui-api"))
	compileOnly(project(":jadx-core"))
	// The analysis command layer (CommandDispatch + 129 commands) and the non-owning
	// AnalysisSession adapter live in jadx-ai-cli. Pinning it to compileOnly keeps the plugin
	// jar thin: the GUI distribution must ship jadx-ai-cli and its input plugins at runtime
	// (see the jadx-gui runtime classpath), which is what makes /execute work in-GUI.
	compileOnly(project(":jadx-ai-cli"))
	compileOnly(project(":jadx-static-analysis"))
	compileOnly("info.picocli:picocli:4.7.5")
	compileOnly("com.fifesoft:rsyntaxtextarea:3.6.1")
	// TabbedPane (jadx-gui) implements ModernDocking's DockingListener, so its types appear
	// in our call sites' signatures; the implementation class itself stays GUI-provided.
	compileOnly(libs.moderndocking.ui)
	compileOnly(libs.moderndocking.single.app)
	// LogCollector extends logback's AppenderBase and LogEvent exposes Level; the GUI supplies
	// logback at runtime, so it must be on the plugin's compile classpath too.
	compileOnly(libs.logback.classic)

	implementation("io.javalin:javalin:6.7.0")
	implementation("com.fasterxml.jackson.core:jackson-databind:2.17.2")
	implementation("com.google.code.gson:gson:2.10.1")

	testImplementation(project(":jadx-gui"))
	testImplementation(project(":jadx-core"))
}

java {
	sourceCompatibility = JavaVersion.VERSION_17
	targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<JavaCompile> {
	options.release.set(17)
}

jacoco {
	toolVersion = "0.8.12"
}

tasks.test {
	// Headless: GUI API tests must not require a real display.
	systemProperty("java.awt.headless", "true")
}

tasks.jacocoTestReport {
	dependsOn(tasks.test)
	reports {
		xml.required.set(true)
		html.required.set(true)
		csv.required.set(false)
	}
}

// Fail the build when the GUI API production sources fall below full coverage.
tasks.register<JacocoCoverageVerification>("jacocoApiCoverageCheck") {
	dependsOn(tasks.test)
	executionData(files("${layout.buildDirectory.get().asFile}/jacoco/test.exec"))
	val mainOutput = sourceSets.main.get().output
	classDirectories.setFrom(mainOutput.asFileTree.matching {
		// Keep the enforced unit-test surface to the currently headless-testable API classes.
		include("jadx/ai/gui/server/CapabilityRegistry.class")
		include("jadx/ai/gui/server/routes/GeneralRoutes.class")
		include("jadx/ai/gui/server/routes/GuiRequestUtils.class")
	})
	sourceDirectories.setFrom(sourceSets.main.get().allSource)
	violationRules {
		rule {
		limit {
			counter = "LINE"
			value = "COVEREDRATIO"
			minimum = "1.0".toBigDecimal()
		}
		}
	}
}
