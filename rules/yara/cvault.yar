/*
  Règles YARA de CVault (les règles publiques YARA-Forge s'ajoutent avec : python -m cvault update --yara)
*/
rule CVault_Famille_Archive
{
    meta:
        description = "Archive factice CVault reconnue par son en-tête, même modifiée"
        score = 85
    strings:
        $entete = "CVAULT-ARCHIVE-CONNUE"
    condition:
        $entete at 0
}
