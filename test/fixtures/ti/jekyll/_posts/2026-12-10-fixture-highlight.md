---
date: 2026-12-10
title: "Fixture <Highlight> Report"
author: Student Analyst
description: A report about <script>alert("desc")</script> loaders.
tags:
  - highlighted-report
  - loaders
pdf: /assets/threat-intel/fixture-report.pdf
---

# Fixture <Highlight> Report

## What we saw

A loader used **curl** to fetch a second stage. See the [main site](/threat-intelligence/) and [a bad link](javascript:alert(1)).

<script>alert("body")</script>

<img src=x onerror=alert(2)>

![chart](/assets/img/chart.png)

## What to do

1. Block the URL.
2. Hunt for `curl -o /tmp/x`.
