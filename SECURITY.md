# Security

UPDS decides what a deployment pipeline may do in a cloud account. A fault in it can be a way to
more permissions than people approved, so reports are taken seriously, for the reference
implementation and for the specification alike.

## What to report

* A way to be granted more than a request's approvers saw, to be granted for longer, or to be
  granted with no approval.
* A way to make an approval service or a grantor act on a document it should refuse: a forged or
  replayed order, receipt or poll, a document two readers read differently.
* A way for a pipeline run, or for code in a pull request, to change what is derived for it.
* A rule of the specification that allows any of this even when it is implemented to the letter.
* Secrets or tokens that the reference implementation writes where they do not belong.

A manifest that is wrong or incomplete is an ordinary issue, unless it leads to one of the above.

## How to report

Privately, through GitHub's private vulnerability reporting on this repository: the **Security**
tab, then **Report a vulnerability**. If that button is not there, open an issue that says only
that you have a security report, with no details, and a private channel will be opened for you.

Please do not put details in a public issue or pull request.

## What happens then

You get an answer that the report arrived. The report is checked against the specification and
the reference implementation, with a test that shows the fault. A fix is released with a note
that says what was wrong, who found it if they wish to be named, and which versions are
affected. A fault in the specification is fixed in the text and in the conformance vectors, so
that other implementations can test for it.

## Which versions

The latest release of the reference implementation, and the current draft of the specification.
