/* 	$OpenBSD: tests.c,v 1.5 2026/12/14 07:51:41 djm Exp $ */
/*
 * Placed in the public domain
 */

#include "includes.h"

#include <stdio.h>

#include "../test_helper/test_helper.h"

void kex_tests(void);
void kex_proposal_tests(void);
void kex_proposal_populate_tests(void);
void kex_names_tests(void);

void
tests(void)
{
	kex_names_tests();
	kex_tests();
	kex_proposal_tests();
	kex_proposal_populate_tests();
}

void
benchmarks(void)
{
	printf("\n");
	kex_tests();
}
