---
title: "Ashes in the Water"
ctf: "RxR CTF"
date: 2026-11-27
category: osint
difficulty: easy
points: 100
flag_format: "RxR{Town_FirstName_DDMMYYYY}"
author: "novacreme"
---

# Ashes in the Water

## Summary

A historical OSINT challenge describing the real-life **Mercy Brown vampire incident** (Exeter, Rhode Island, 1892) — one of the most famous New England vampire panic cases. The flag requires identifying the town, the brother's first name, and the exact date of the exhumation.

## Solution

### Step 1: Identify the Historical Event

The challenge description maps precisely to a known historical case:

| Clue in Challenge | Historical Detail |
|---|---|
| "New England, 1892" | Exeter, Rhode Island, USA |
| "Consumption wiping out a farming family" | The Brown family and tuberculosis |
| "19-year-old girl buried in dead of winter" | **Mercy Lena Brown**, died January 1892 |
| "Still had blood in her heart" | Mercy was stored in an above-ground crypt over winter, preserving her body |
| "Cut the heart out, burned on a nearby rock" | The folk ritual performed on Mercy Brown |
| "Ashes stirred into water, given to the dying brother" | Administered to her brother **Edwin Brown** |

Searching for `New England 1892 consumption vampire exhumation heart burned ashes water brother` immediately surfaces the **Mercy Brown** case on Wikipedia, History.com, and multiple vampire folklore databases.

### Step 2: Extract the Three Flag Components

**Town:** The event took place in **Exeter**, Rhode Island.

**Brother's first name:** The only son who drank the ashes was **Edwin** (Edwin Brown). He died two months later on May 2, 1892.

**Exact date of exhumation:** A second search for `Mercy Brown exhumation exact date March 1892` confirms the bodies were dug up on **March 17, 1892** → `17031892`.

```
Town     → Exeter
Name     → Edwin
Date     → 17031892  (March 17, 1892)
```

## Flag

```
RxR{Exeter_Edwin_17031892}
```
