plugins {
	id("jadx-library")
}

dependencies {
	api(project(":jadx-core"))

	implementation(libs.gson)

	testImplementation(libs.junit)
	testImplementation(libs.assertj)
	testRuntimeOnly("org.junit.platform:junit-platform-launcher")
	testRuntimeOnly(project(":jadx-plugins:jadx-dex-input"))
	testRuntimeOnly(project(":jadx-plugins:jadx-smali-input"))
}
