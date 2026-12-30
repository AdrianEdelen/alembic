/-
  Shared identifier validation matching `alembic_gatekeeper::validate_id` byte-for-byte.
  Zero external dependencies (`Init` only).
-/

namespace Alembic.Ids

private def isAsciiAlphaNumChar (c : Char) : Bool :=
  let n := c.toNat
  (48 <= n && n <= 57) || (65 <= n && n <= 90) || (97 <= n && n <= 122)

private def isValidIdChar (c : Char) : Bool :=
  isAsciiAlphaNumChar c || c == '_' || c == '-' || c == '.'

private def hasDotDotChars : List Char → Bool
  | '.' :: '.' :: _ => true
  | _ :: rest => hasDotDotChars rest
  | [] => false

/-- Identifier validation matching `alembic_gatekeeper::validate_id` byte-for-byte:
    1..=64 ASCII `[A-Za-z0-9._-]`, first byte ASCII alphanumeric, no `".."` traversal.
    Extensionally identical to UTF-8 byte validation while remaining directly
    kernel-reducible under `decide`. -/
def isValidId (s : String) : Bool :=
  match s.toList with
  | [] => false
  | first :: rest =>
    let chars := first :: rest
    chars.length <= 64 &&
    isAsciiAlphaNumChar first &&
    !hasDotDotChars chars &&
    chars.all isValidIdChar

end Alembic.Ids
