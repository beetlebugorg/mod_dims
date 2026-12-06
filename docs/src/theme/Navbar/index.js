// The site header is the header of the beetlebug site kit (kit/plugin.js).
// This navbar keeps only the docs menu of Docusaurus for a small screen:
// a bar with a button that opens the sidebar of the docs. It also gives
// the theme choice of the kit button to the color mode of Docusaurus, so
// the code blocks follow it. The bar has the class "navbar": the table of
// contents of Docusaurus reads the height of the first .navbar.
import React, {useEffect} from 'react';
import clsx from 'clsx';
import {useColorMode} from '@docusaurus/theme-common';
import {useNavbarMobileSidebar} from '@docusaurus/theme-common/internal';
import NavbarMobileSidebar from '@theme/Navbar/MobileSidebar';
import IconMenu from '@theme/Icon/Menu';

export default function Navbar() {
  const mobileSidebar = useNavbarMobileSidebar();
  const {setColorMode} = useColorMode();
  useEffect(() => {
    const onChange = (e) => setColorMode(e.detail === 'light' || e.detail === 'dark' ? e.detail : null);
    document.addEventListener('themechange', onChange);
    return () => document.removeEventListener('themechange', onChange);
  }, [setColorMode]);
  return (
    <nav aria-label="Docs" className={clsx('navbar', 'bb-docbar', mobileSidebar.shown && 'navbar-sidebar--show')}>
      {!mobileSidebar.disabled && <button
        type="button"
        className="bb-docbar__toggle"
        aria-label="Open the docs menu"
        aria-expanded={mobileSidebar.shown}
        onClick={mobileSidebar.toggle}>
        <IconMenu width={22} height={22} />
        <span>Docs menu</span>
      </button>}
      <div role="presentation" className="navbar-sidebar__backdrop" onClick={mobileSidebar.toggle} />
      <NavbarMobileSidebar />
    </nav>
  );
}
