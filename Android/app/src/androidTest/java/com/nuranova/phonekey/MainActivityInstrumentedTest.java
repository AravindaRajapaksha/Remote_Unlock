package com.nuranova.phonekey;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.withId;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static org.hamcrest.Matchers.containsString;

import androidx.test.ext.junit.rules.ActivityScenarioRule;
import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;

/**
 * Instrumented UI test verifying that all required Phase 01 visual sections are rendered
 * when launching {@link MainActivity} on a physical device (e.g., Samsung Galaxy S21 FE)
 * or Android emulator.
 */
@RunWith(AndroidJUnit4.class)
public class MainActivityInstrumentedTest {

    @Rule
    public ActivityScenarioRule<MainActivity> activityRule =
            new ActivityScenarioRule<>(MainActivity.class);

    @Test
    public void mainScreenDisplaysBrandingBiometricSectionAndTelemetry() {
        onView(withId(R.id.tvBrandName)).check(matches(isDisplayed()));
        onView(withId(R.id.tvBrandName)).check(matches(withText("PhoneKey")));

        onView(withId(R.id.tvTagline)).check(matches(isDisplayed()));
        onView(withId(R.id.tvTagline)).check(matches(withText("Your Phone. Your Key.")));

        onView(withId(R.id.tvAvailabilityStatus)).check(matches(isDisplayed()));
        onView(withId(R.id.ivFingerprintIcon)).check(matches(isDisplayed()));
        onView(withId(R.id.btnAuthenticate)).check(matches(isDisplayed()));
        onView(withId(R.id.cardAuthResult)).check(matches(isDisplayed()));
        onView(withId(R.id.tvAppVersion)).check(matches(withText(containsString("PhoneKey v"))));
    }
}
